use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use crate::index::SearchHit;
use crate::scanner::{ScanReport, SecretFinding, SlowEndpoint};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const MAGENTA: &str = "\x1b[35m";

#[derive(Debug, Clone, Serialize)]
pub struct EndpointSummary {
    pub endpoint: String,
    pub count: usize,
    pub max_ms: u64,
    pub avg_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct GroupedScanReport<'a> {
    pub files_scanned: usize,
    pub endpoint_summaries: Vec<EndpointSummary>,
    pub slow_endpoints: &'a [SlowEndpoint],
    pub secrets: &'a [SecretFinding],
}

#[derive(Debug, Serialize)]
pub struct IndexReport {
    pub index_dir: String,
    pub documents_indexed: usize,
    pub elapsed_ms: u128,
}

#[derive(Debug, Serialize)]
pub struct SearchReport<'a> {
    pub query: &'a str,
    pub hit_count: usize,
    pub elapsed_ms: u128,
    pub hits: &'a [SearchHit],
}

fn banner(title: &str) {
    let line = format!("  LOGPULSE  ·  {title}");
    println!("{CYAN}{BOLD}╔══════════════════════════════════════════════════════════════════╗{RESET}");
    println!("{CYAN}{BOLD}║{RESET}{BOLD}{line:<66}{RESET}{CYAN}{BOLD}║{RESET}");
    println!("{CYAN}{BOLD}╚══════════════════════════════════════════════════════════════════╝{RESET}");
}

fn format_bar(value: u64, max_value: u64, width: usize) -> String {
    if max_value == 0 || width == 0 {
        return String::new();
    }
    let filled = ((value as f64 / max_value as f64) * width as f64).round() as usize;
    let filled = filled.clamp(1, width);
    let color = if filled as f64 / width as f64 >= 0.75 {
        RED
    } else if filled as f64 / width as f64 >= 0.45 {
        YELLOW
    } else {
        GREEN
    };
    format!("{color}{}{RESET}", "█".repeat(filled))
}

fn format_num(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub fn summarize_endpoints(slow_endpoints: &[SlowEndpoint]) -> Vec<EndpointSummary> {
    let mut stats: HashMap<&str, (usize, u64, u128)> = HashMap::new();

    for item in slow_endpoints {
        let entry = stats.entry(item.endpoint.as_str()).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 = entry.1.max(item.duration_ms);
        entry.2 += item.duration_ms as u128;
    }

    let mut summaries: Vec<EndpointSummary> = stats
        .into_iter()
        .map(|(endpoint, (count, max_ms, total_ms))| EndpointSummary {
            endpoint: endpoint.to_string(),
            count,
            max_ms,
            avg_ms: total_ms as f64 / count as f64,
        })
        .collect();

    summaries.sort_by(|a, b| b.max_ms.cmp(&a.max_ms).then_with(|| b.count.cmp(&a.count)));
    summaries
}

pub fn print_scan_report(
    report: &ScanReport,
    min_ms: u64,
    elapsed: Duration,
    as_json: bool,
) -> Result<()> {
    let summaries = summarize_endpoints(&report.slow_endpoints);

    if as_json {
        let payload = GroupedScanReport {
            files_scanned: report.files_scanned,
            endpoint_summaries: summaries,
            slow_endpoints: &report.slow_endpoints,
            secrets: &report.secrets,
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    banner("Parallel Scan Report");
    println!(
        "  {DIM}Files scanned :{RESET} {BOLD}{}{RESET}",
        format_num(report.files_scanned)
    );
    println!("  {DIM}Completed in  :{RESET} {GREEN}{BOLD}{:.2?}{RESET}", elapsed);
    println!("  {DIM}Threshold     :{RESET} >= {min_ms} ms");
    println!(
        "  {DIM}Findings      :{RESET} {YELLOW}{} slow endpoints{RESET} · {} potential secrets\n",
        summaries.len(),
        if report.secrets.is_empty() {
            format!("{GREEN}0{RESET}")
        } else {
            format!("{RED}{}{RESET}", report.secrets.len())
        }
    );

    println!(
        "  {BOLD}SLOW ENDPOINT SUMMARY{RESET}  {DIM}({} total hits){RESET}",
        format_num(report.slow_endpoints.len())
    );
    if summaries.is_empty() {
        println!("  {GREEN}✓ No slow endpoints exceeded {min_ms} ms.{RESET}\n");
    } else {
        let peak_ms = summaries.first().map(|s| s.max_ms).unwrap_or(1);
        println!(
            "  {DIM}{:<28} {:>7} {:>10} {:>10}  {}{RESET}",
            "Endpoint", "Hits", "Max (ms)", "Avg (ms)", "Severity"
        );
        println!("  {DIM}{}{RESET}", "─".repeat(68));
        for s in summaries.iter().take(15) {
            let bar = format_bar(s.max_ms, peak_ms, 10);
            println!(
                "  {:<28} {:>7} {:>10} {:>10.1}  {}",
                s.endpoint,
                format_num(s.count),
                format_num(s.max_ms as usize),
                s.avg_ms,
                bar
            );
        }
        println!();
    }

    if !report.slow_endpoints.is_empty() {
        println!("  {BOLD}TOP SLOWEST REQUESTS{RESET}");
        println!("  {DIM}{}{RESET}", "─".repeat(68));
        for item in report.slow_endpoints.iter().take(8) {
            let color = if item.duration_ms >= min_ms * 3 {
                RED
            } else {
                YELLOW
            };
            println!(
                "  {color}[{:>5} ms]{RESET} {:<26} {DIM}({}:{}){RESET}",
                item.duration_ms, item.endpoint, item.file, item.line
            );
        }
        println!();
    }

    println!(
        "  {BOLD}POTENTIAL SECRETS{RESET}  {DIM}({}){RESET}",
        report.secrets.len()
    );
    println!("  {DIM}{}{RESET}", "─".repeat(68));
    if report.secrets.is_empty() {
        println!("  {GREEN}✓ No hardcoded secrets detected.{RESET}");
    } else {
        for secret in &report.secrets {
            println!(
                "  {RED}●{RESET} {BOLD}{:<22}{RESET} {MAGENTA}{}:{}{RESET}",
                secret.rule, secret.file, secret.line
            );
            println!("    {DIM}{}{RESET}", secret.preview);
        }
    }
    println!();

    Ok(())
}

pub fn print_index_report(
    index_dir: &Path,
    doc_count: usize,
    elapsed: Duration,
    as_json: bool,
) -> Result<()> {
    let dir_str = index_dir.display().to_string();

    if as_json {
        let payload = IndexReport {
            index_dir: dir_str,
            documents_indexed: doc_count,
            elapsed_ms: elapsed.as_millis(),
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    banner("Full-Text Index Built");
    println!("  {DIM}Index dir     :{RESET} {dir_str}");
    println!(
        "  {DIM}Lines indexed :{RESET} {BOLD}{}{RESET}",
        format_num(doc_count)
    );
    println!("  {DIM}Completed in  :{RESET} {GREEN}{BOLD}{:.2?}{RESET}\n", elapsed);
    Ok(())
}

pub fn print_search_report(
    query: &str,
    hits: &[SearchHit],
    elapsed: Duration,
    as_json: bool,
) -> Result<()> {
    if as_json {
        let payload = SearchReport {
            query,
            hit_count: hits.len(),
            elapsed_ms: elapsed.as_millis(),
            hits,
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    banner("Instant Search Results");
    println!("  {DIM}Query         :{RESET} {BOLD}{query}{RESET}");
    println!(
        "  {DIM}Matches       :{RESET} {BOLD}{}{RESET} in {GREEN}{BOLD}{:.2?}{RESET}\n",
        hits.len(),
        elapsed
    );

    if hits.is_empty() {
        println!("  {YELLOW}No matches found.{RESET}\n");
        return Ok(());
    }

    for (idx, hit) in hits.iter().enumerate() {
        println!(
            "  {CYAN}{:>2}.{RESET} {MAGENTA}{}:{}{RESET}  {DIM}(score {:.2}){RESET}",
            idx + 1,
            hit.path,
            hit.line,
            hit.score
        );
        println!("      {}", hit.body.trim());
    }
    println!();

    Ok(())
}
