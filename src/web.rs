use anyhow::{Context, Result};
use serde::Serialize;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use crate::anomaly::{self, ErrorGroup};
use crate::index::{self, SearchHit};
use crate::report::{self, EndpointSummary};
use crate::scanner::{self, Scanner, SecretFinding, SlowEndpoint};

#[derive(Debug, Clone, Serialize)]
struct DashboardData {
    source_path: String,
    min_ms: u64,
    files_scanned: usize,
    lines_indexed: usize,
    scan_ms: u128,
    errors_ms: u128,
    index_ms: u128,
    total_slow_hits: usize,
    endpoint_summaries: Vec<EndpointSummary>,
    top_slow_requests: Vec<SlowEndpoint>,
    secrets: Vec<SecretFinding>,
    error_groups: Vec<ErrorGroup>,
}

#[derive(Debug, Serialize)]
struct WebSearchResponse {
    query: String,
    elapsed_ms: f64,
    hit_count: usize,
    hits: Vec<SearchHit>,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

struct ServerState {
    source_path: PathBuf,
    index_dir: PathBuf,
    initial_data: DashboardData,
}

/// Runs scan, error grouping, and indexing, then serves a live localhost dashboard.
pub fn serve_dashboard(
    source_path: &Path,
    index_dir: &Path,
    min_ms: u64,
    port: u16,
) -> Result<()> {
    let initial_data = build_dashboard_data(source_path, index_dir, min_ms)?;
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr)
        .with_context(|| format!("failed to bind localhost server on {addr}"))?;

    println!("\x1b[36m\x1b[1m╔══════════════════════════════════════════════════════════════════╗\x1b[0m");
    println!("\x1b[36m\x1b[1m║\x1b[0m\x1b[1m  LOGPULSE  ·  Localhost Web Dashboard                            \x1b[0m\x1b[36m\x1b[1m║\x1b[0m");
    println!("\x1b[36m\x1b[1m╚══════════════════════════════════════════════════════════════════╝\x1b[0m");
    println!("  \x1b[2mSource        :\x1b[0m {}", source_path.display());
    println!("  \x1b[2mFiles scanned :\x1b[0m {}", initial_data.files_scanned);
    println!("  \x1b[2mLines indexed :\x1b[0m {}", initial_data.lines_indexed);
    println!("  \x1b[2mDashboard URL :\x1b[0m \x1b[32m\x1b[1mhttp://{addr}\x1b[0m");
    println!("  \x1b[2mStatus        :\x1b[0m Press Ctrl+C to stop.\n");

    let state = Arc::new(ServerState {
        source_path: source_path.to_path_buf(),
        index_dir: index_dir.to_path_buf(),
        initial_data,
    });

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let state = Arc::clone(&state);
                std::thread::spawn(move || {
                    let _ = handle_client(stream, &state);
                });
            }
            Err(err) => eprintln!("connection error: {err}"),
        }
    }

    Ok(())
}

fn build_dashboard_data(
    source_path: &Path,
    index_dir: &Path,
    min_ms: u64,
) -> Result<DashboardData> {
    let scan_start = Instant::now();
    let scanner = Scanner::new(min_ms)?;
    let scan_report = scanner.scan_path(source_path);
    let scan_ms = scan_start.elapsed().as_millis();

    let err_start = Instant::now();
    let files = scanner::collect_files(source_path);
    let mut error_groups = anomaly::group_errors_from_paths(&files);
    error_groups.truncate(25);
    let errors_ms = err_start.elapsed().as_millis();

    let idx_start = Instant::now();
    let lines_indexed = index::build_index(source_path, index_dir)?;
    let index_ms = idx_start.elapsed().as_millis();

    let endpoint_summaries = report::summarize_endpoints(&scan_report.slow_endpoints);
    let total_slow_hits = scan_report.slow_endpoints.len();
    let top_slow_requests = scan_report.slow_endpoints.into_iter().take(15).collect();

    Ok(DashboardData {
        source_path: source_path.display().to_string(),
        min_ms,
        files_scanned: scan_report.files_scanned,
        lines_indexed,
        scan_ms,
        errors_ms,
        index_ms,
        total_slow_hits,
        endpoint_summaries,
        top_slow_requests,
        secrets: scan_report.secrets,
        error_groups,
    })
}

fn handle_client(mut stream: TcpStream, state: &ServerState) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }

    let raw_target = request_line.split_whitespace().nth(1).unwrap_or("/");
    let (path, query_string) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    match path {
        "/" | "/index.html" => send_response(&mut stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes()),
        "/logo.svg" => send_response(&mut stream, "200 OK", "image/svg+xml; charset=utf-8", LOGO_SVG.as_bytes()),
        "/api/overview" => {
            let body = serde_json::to_vec(&state.initial_data)?;
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &body)
        }
        "/api/rescan" => {
            let new_min_ms = parse_query_param(query_string, "min_ms")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(state.initial_data.min_ms);
            let t0 = Instant::now();
            match Scanner::new(new_min_ms) {
                Ok(scanner) => {
                    let scan_report = scanner.scan_path(&state.source_path);
                    let mut updated = state.initial_data.clone();
                    updated.min_ms = new_min_ms;
                    updated.scan_ms = t0.elapsed().as_millis();
                    updated.total_slow_hits = scan_report.slow_endpoints.len();
                    updated.endpoint_summaries =
                        report::summarize_endpoints(&scan_report.slow_endpoints);
                    updated.top_slow_requests =
                        scan_report.slow_endpoints.into_iter().take(15).collect();
                    updated.secrets = scan_report.secrets;
                    let body = serde_json::to_vec(&updated)?;
                    send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &body)
                }
                Err(err) => send_json_error(&mut stream, "400 Bad Request", &err.to_string()),
            }
        }
        "/api/search" => {
            let query = parse_query_param(query_string, "q").unwrap_or_default();
            let limit = parse_query_param(query_string, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(20)
                .clamp(1, 100);

            if query.trim().is_empty() {
                let empty = WebSearchResponse {
                    query,
                    elapsed_ms: 0.0,
                    hit_count: 0,
                    hits: Vec::new(),
                };
                let body = serde_json::to_vec(&empty)?;
                return send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &body);
            }

            let t0 = Instant::now();
            match index::search_index(&state.index_dir, &query, limit) {
                Ok(hits) => {
                    let payload = WebSearchResponse {
                        query,
                        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                        hit_count: hits.len(),
                        hits,
                    };
                    let body = serde_json::to_vec(&payload)?;
                    send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &body)
                }
                Err(err) => send_json_error(&mut stream, "400 Bad Request", &err.to_string()),
            }
        }
        _ => send_json_error(&mut stream, "404 Not Found", "Route not found"),
    }
}

fn send_json_error(stream: &mut TcpStream, status: &str, message: &str) -> Result<()> {
    let body = serde_json::to_vec(&ErrorResponse {
        error: message.to_string(),
    })?;
    send_response(stream, status, "application/json; charset=utf-8", &body)
}

fn send_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

fn parse_query_param(query_string: &str, key: &str) -> Option<String> {
    for pair in query_string.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const LOGO_SVG: &str = include_str!("../assets/logo.svg");

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>LogPulse · Local Code & Log Analyzer</title>
  <style>
    :root {
      --bg: #0b1020;
      --surface: #121931;
      --surface-2: #182242;
      --border: #26335c;
      --text: #eef2ff;
      --muted: #9aa8d0;
      --cyan: #38bdf8;
      --green: #34d399;
      --yellow: #fbbf24;
      --red: #f87171;
      --purple: #a78bfa;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top right, #172347 0%, var(--bg) 55%);
      color: var(--text);
      line-height: 1.5;
    }
    .container {
      max-width: 1180px;
      margin: 0 auto;
      padding: 28px 20px 60px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      margin-bottom: 22px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 14px;
    }
    .subtitle { color: var(--muted); font-size: 14px; margin-top: 2px; }
    .pill {
      background: rgba(52, 211, 153, 0.14);
      border: 1px solid rgba(52, 211, 153, 0.4);
      color: var(--green);
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 13px;
      font-weight: 600;
    }
    .story-box {
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.12), rgba(167, 139, 250, 0.10));
      border: 1px solid rgba(56, 189, 248, 0.35);
      border-radius: 14px;
      padding: 18px 20px;
      margin-bottom: 22px;
    }
    .story-label {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--cyan);
      font-weight: 700;
      margin-bottom: 6px;
    }
    .story-text { font-size: 16px; color: var(--text); margin: 0; }
    .kpis {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px;
    }
    .kpi-title { font-size: 13px; color: var(--muted); font-weight: 600; }
    .kpi-value { font-size: 28px; font-weight: 800; margin: 6px 0 4px; }
    .kpi-explain { font-size: 12.5px; color: var(--muted); margin: 0; }
    .section {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px;
      margin-bottom: 22px;
    }
    .section-head {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      margin-bottom: 14px;
    }
    .section-title { font-size: 18px; font-weight: 700; margin: 0; }
    .section-desc { font-size: 13.5px; color: var(--muted); margin: 4px 0 0; }
    .search-row {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 12px;
    }
    input[type="text"], input[type="number"] {
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 14px;
      font-size: 14px;
      outline: none;
    }
    input[type="text"]:focus, input[type="number"]:focus {
      border-color: var(--cyan);
    }
    input[type="text"] { flex: 1; min-width: 240px; }
    button {
      background: var(--cyan);
      color: #07111e;
      border: none;
      border-radius: 10px;
      padding: 10px 16px;
      font-weight: 700;
      font-size: 14px;
      cursor: pointer;
    }
    button:hover { opacity: 0.92; }
    .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
    .chip {
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      cursor: pointer;
    }
    .chip:hover { color: var(--text); border-color: var(--cyan); }
    table { width: 100%; border-collapse: collapse; font-size: 14px; }
    th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }
    .num { text-align: right; font-variant-numeric: tabular-nums; }
    .bar-wrap { width: 140px; background: var(--bg); border-radius: 999px; height: 10px; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
    }
    .badge-red { background: rgba(248, 113, 113, 0.16); color: var(--red); }
    .badge-yellow { background: rgba(251, 191, 36, 0.16); color: var(--yellow); }
    .badge-green { background: rgba(52, 211, 153, 0.16); color: var(--green); }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12.5px;
    }
    .item-box {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
      margin-bottom: 10px;
    }
    .item-meta { color: var(--muted); font-size: 12.5px; margin-top: 4px; }
    .solution-box {
      margin-top: 8px;
      padding: 8px 10px;
      border-radius: 8px;
      background: rgba(52, 211, 153, 0.08);
      border-left: 3px solid var(--green);
      font-size: 12.5px;
      color: #d1fae5;
    }
    .solution-label { font-weight: 700; color: var(--green); }
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
      gap: 20px;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <img src="/logo.svg" alt="LogPulse Logo" style="height:64px;width:auto;display:block;" />
        <div>
          <div class="subtitle" id="sourceMeta">Loading local analysis...</div>
        </div>
      </div>
      <div class="pill">100% Local · Rust Powered</div>
    </header>

    <div class="story-box">
      <div class="story-label">Plain-English Summary — What LogPulse Found</div>
      <p class="story-text" id="plainSummary">Analyzing your local files...</p>
    </div>

    <section class="kpis">
      <div class="card">
        <div class="kpi-title">Files &amp; Lines Indexed</div>
        <div class="kpi-value" id="kpiFiles">—</div>
        <p class="kpi-explain" id="kpiFilesNote">Parallel CPU scan keeps all data private on your machine.</p>
      </div>
      <div class="card">
        <div class="kpi-title">Slow API Endpoints</div>
        <div class="kpi-value" style="color: var(--yellow)" id="kpiSlow">—</div>
        <p class="kpi-explain" id="kpiSlowNote">Routes slower than your latency threshold.</p>
      </div>
      <div class="card">
        <div class="kpi-title">Potential Leaked Secrets</div>
        <div class="kpi-value" id="kpiSecrets">—</div>
        <p class="kpi-explain">Hardcoded API keys or tokens detected and safely masked.</p>
      </div>
      <div class="card">
        <div class="kpi-title">Grouped Error Patterns</div>
        <div class="kpi-value" style="color: var(--cyan)" id="kpiErrors">—</div>
        <p class="kpi-explain">Repeated error lines collapsed into unique root-cause shapes.</p>
      </div>
    </section>

    <section class="section">
      <div class="section-head">
        <div>
          <h2 class="section-title">Instant Full-Text Search</h2>
          <p class="section-desc">Search every indexed log and code line in milliseconds using the local Tantivy search engine.</p>
        </div>
        <div class="subtitle" id="searchTiming"></div>
      </div>
      <div class="search-row">
        <input id="searchInput" type="text" value="timeout AND error" placeholder="Try: timeout AND error, 500, /api/checkout..." />
        <button onclick="runSearch()">Search</button>
      </div>
      <div class="chips">
        <span class="chip" onclick="quickSearch('timeout AND error')">timeout AND error</span>
        <span class="chip" onclick="quickSearch('500')">500</span>
        <span class="chip" onclick="quickSearch('checkout')">checkout</span>
        <span class="chip" onclick="quickSearch('retrying')">retrying</span>
      </div>
      <div id="searchResults"></div>
    </section>

    <section class="section">
      <div class="section-head">
        <div>
          <h2 class="section-title">Slowest API Endpoints</h2>
          <p class="section-desc">Shows which routes are slowing down users, how often they happen, and recommended fixes.</p>
        </div>
        <div style="display:flex; align-items:center; gap:8px;">
          <label for="minMsInput" class="subtitle">Threshold (ms):</label>
          <input id="minMsInput" type="number" value="1000" min="1" style="width:105px" />
          <button onclick="rescanThreshold()">Apply</button>
        </div>
      </div>
      <div id="slowTableWrap"></div>
    </section>

    <div class="grid-2">
      <section class="section">
        <div class="section-head">
          <div>
            <h2 class="section-title">Top Grouped Error Patterns</h2>
            <p class="section-desc">Instead of reading thousands of duplicate lines, variable IDs and times are replaced with placeholders like <code>&lt;num&gt;</code> and <code>&lt;ts&gt;</code>, paired with recommended solutions.</p>
          </div>
        </div>
        <div id="errorGroupsWrap"></div>
      </section>

      <section class="section">
        <div class="section-head">
          <div>
            <h2 class="section-title">Security &amp; Secret Findings</h2>
            <p class="section-desc">Flags accidental credentials in code or config files with exact locations and remediation steps.</p>
          </div>
        </div>
        <div id="secretsWrap"></div>
      </section>
    </div>
  </div>

  <script>
    const fmt = (n) => Number(n).toLocaleString();
    const esc = (s) => String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

    function suggestEndpointFix(endpoint, maxMs) {
      const ep = endpoint.toLowerCase();
      if (ep.includes("export") || ep.includes("report")) {
        return "Move heavy report/export generation to an async background job and stream results.";
      }
      if (ep.includes("search")) {
        return "Add an inverted/database index, enforce pagination limits, and cache frequent queries.";
      }
      if (ep.includes("checkout") || ep.includes("pay")) {
        return "Use DB connection pooling, set strict upstream timeouts, and offload non-critical steps.";
      }
      if (maxMs >= 3000) {
        return "Critical (>3s): Profile slow DB/API calls, add indexes, and introduce response caching.";
      }
      return "Add caching, optimize database queries, or parallelize independent downstream calls.";
    }

    function suggestErrorFix(template) {
      const t = template.toLowerCase();
      if (t.includes("database") || t.includes("sql") || t.includes("query")) {
        return "Check slow DB queries, add missing indexes, and verify connection pool size.";
      }
      if (t.includes("timeout") || t.includes("upstream") || t.includes("retrying")) {
        return "Set bounded timeouts, use exponential backoff retries, and add a circuit breaker.";
      }
      if (t.includes("500") || t.includes("fatal") || t.includes("panic") || t.includes("exception")) {
        return "Inspect the sample line, add input/null guards, and return a handled error response.";
      }
      return "Review the sample file and line number, add structured error handling, and monitor spikes.";
    }

    function suggestSecretFix(rule) {
      const r = rule.toLowerCase();
      if (r.includes("aws")) {
        return "Revoke & rotate this key in AWS IAM immediately; use IAM Roles or environment variables.";
      }
      if (r.includes("github")) {
        return "Revoke the token in GitHub Settings and switch to a scoped secret or GitHub App.";
      }
      if (r.includes("private key")) {
        return "Remove the private key from source/history and store it in a secret manager or KMS.";
      }
      return "Revoke & rotate this API token, load it from .env/secret manager, and add .env to .gitignore.";
    }

    function renderOverview(data) {
      document.getElementById("sourceMeta").textContent =
        `Folder: ${data.source_path} · Scan ${data.scan_ms} ms · Index ${data.index_ms} ms`;
      document.getElementById("minMsInput").value = data.min_ms;

      const topRoute = data.endpoint_summaries[0];
      const routeSentence = topRoute
        ? `The slowest route is ${topRoute.endpoint} (peaked at ${fmt(topRoute.max_ms)} ms across ${fmt(topRoute.count)} slow requests). ` +
          `Priority fix: ${suggestEndpointFix(topRoute.endpoint, topRoute.max_ms)}`
        : `No routes exceeded ${fmt(data.min_ms)} ms.`;

      document.getElementById("plainSummary").textContent =
        `LogPulse scanned ${fmt(data.files_scanned)} files (${fmt(data.lines_indexed)} lines) in ${data.scan_ms} ms. ` +
        `It found ${data.endpoint_summaries.length} slow endpoints (>= ${fmt(data.min_ms)} ms), ` +
        `${data.secrets.length} potential leaked secrets, and ${data.error_groups.length} recurring error patterns. ` +
        routeSentence;

      document.getElementById("kpiFiles").textContent = `${fmt(data.files_scanned)} files`;
      document.getElementById("kpiFilesNote").textContent =
        `${fmt(data.lines_indexed)} lines indexed locally in ${data.index_ms} ms.`;

      document.getElementById("kpiSlow").textContent = `${data.endpoint_summaries.length} routes`;
      document.getElementById("kpiSlowNote").textContent =
        `${fmt(data.total_slow_hits)} total requests >= ${fmt(data.min_ms)} ms.`;

      const secEl = document.getElementById("kpiSecrets");
      secEl.textContent = `${data.secrets.length} found`;
      secEl.style.color = data.secrets.length > 0 ? "var(--red)" : "var(--green)";

      document.getElementById("kpiErrors").textContent = `${data.error_groups.length} shapes`;

      const slowWrap = document.getElementById("slowTableWrap");
      if (data.endpoint_summaries.length === 0) {
        slowWrap.innerHTML = `<span class="badge badge-green">No endpoints exceeded ${fmt(data.min_ms)} ms</span>`;
      } else {
        const peak = data.endpoint_summaries[0].max_ms || 1;
        const rows = data.endpoint_summaries.map((s) => {
          const pct = Math.max(8, Math.round((s.max_ms / peak) * 100));
          const color = pct >= 75 ? "var(--red)" : pct >= 45 ? "var(--yellow)" : "var(--green)";
          return `<tr>
            <td>
              <div class="mono">${esc(s.endpoint)}</div>
              <div class="item-meta" style="color:var(--green)">Fix: ${esc(suggestEndpointFix(s.endpoint, s.max_ms))}</div>
            </td>
            <td class="num">${fmt(s.count)}</td>
            <td class="num"><strong>${fmt(s.max_ms)}</strong></td>
            <td class="num">${s.avg_ms.toFixed(1)}</td>
            <td><div class="bar-wrap"><div class="bar-fill" style="width:${pct}%;background:${color}"></div></div></td>
          </tr>`;
        }).join("");
        slowWrap.innerHTML = `<table>
          <thead><tr><th>Endpoint &amp; Recommended Fix</th><th class="num">Slow Hits</th><th class="num">Max (ms)</th><th class="num">Avg (ms)</th><th>Severity</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>`;
      }

      const errWrap = document.getElementById("errorGroupsWrap");
      if (data.error_groups.length === 0) {
        errWrap.innerHTML = `<span class="badge badge-green">No error-like log lines found</span>`;
      } else {
        errWrap.innerHTML = data.error_groups.slice(0, 8).map((g) => {
          const cls = g.count >= 50 ? "badge-red" : "badge-yellow";
          return `<div class="item-box">
            <div><span class="badge ${cls}">${fmt(g.count)}x</span> <span class="mono">${esc(g.template)}</span></div>
            <div class="item-meta">Example at <span class="mono">${esc(g.sample_file)}:${g.sample_line}</span></div>
            <div class="solution-box"><span class="solution-label">Solution:</span> ${esc(suggestErrorFix(g.template))}</div>
          </div>`;
        }).join("");
      }

      const secWrap = document.getElementById("secretsWrap");
      if (data.secrets.length === 0) {
        secWrap.innerHTML = `<span class="badge badge-green">No hardcoded secrets detected</span>`;
      } else {
        secWrap.innerHTML = data.secrets.map((s) => `
          <div class="item-box">
            <div><span class="badge badge-red">${esc(s.rule)}</span> <span class="mono">${esc(s.file)}:${s.line}</span></div>
            <div class="item-meta mono">${esc(s.preview)}</div>
            <div class="solution-box"><span class="solution-label">Solution:</span> ${esc(suggestSecretFix(s.rule))}</div>
          </div>
        `).join("");
      }
    }

    async function loadOverview() {
      const res = await fetch("/api/overview");
      const data = await res.json();
      renderOverview(data);
    }

    async function rescanThreshold() {
      const ms = Math.max(1, Number(document.getElementById("minMsInput").value || 1000));
      const res = await fetch(`/api/rescan?min_ms=${ms}`);
      const data = await res.json();
      renderOverview(data);
    }

    function quickSearch(q) {
      document.getElementById("searchInput").value = q;
      runSearch();
    }

    async function runSearch() {
      const q = document.getElementById("searchInput").value.trim();
      const res = await fetch(`/api/search?q=${encodeURIComponent(q)}&limit=8`);
      const data = await res.json();
      const timing = document.getElementById("searchTiming");
      const box = document.getElementById("searchResults");

      if (data.error) {
        timing.textContent = "";
        box.innerHTML = `<div class="item-box"><span class="badge badge-red">Query error</span> ${esc(data.error)}</div>`;
        return;
      }

      timing.textContent = `${data.hit_count} matches in ${data.elapsed_ms.toFixed(2)} ms`;
      if (data.hits.length === 0) {
        box.innerHTML = `<div class="item-meta">No matching lines found for "${esc(q)}".</div>`;
        return;
      }

      box.innerHTML = data.hits.map((h, i) => `
        <div class="item-box">
          <div><strong>#${i + 1}</strong> <span class="mono" style="color:var(--purple)">${esc(h.path)}:${esc(h.line)}</span>
            <span class="item-meta">(score ${h.score.toFixed(2)})</span></div>
          <div class="item-meta mono">${esc(h.body)}</div>
        </div>
      `).join("");
    }

    document.getElementById("searchInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") runSearch();
    });

    loadOverview().then(runSearch);
  </script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_query_parameters() {
        let qs = "q=timeout+AND%20error&limit=10";
        assert_eq!(
            parse_query_param(qs, "q").as_deref(),
            Some("timeout AND error")
        );
        assert_eq!(parse_query_param(qs, "limit").as_deref(), Some("10"));
        assert_eq!(parse_query_param(qs, "missing"), None);
    }
}
