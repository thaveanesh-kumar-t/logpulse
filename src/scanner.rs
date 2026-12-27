use rayon::prelude::*;
use regex::Regex;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".logpulse-idx"];
const ALLOWED_EXTS: &[&str] = &[
    "log", "txt", "rs", "py", "js", "ts", "json", "env", "yaml", "yml",
];

#[derive(Debug, Clone, Serialize)]
pub struct SlowEndpoint {
    pub file: String,
    pub line: usize,
    pub endpoint: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretFinding {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub preview: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub slow_endpoints: Vec<SlowEndpoint>,
    pub secrets: Vec<SecretFinding>,
}

/// Collects supported text, code, and log files under `root`, skipping noisy directories.
pub fn collect_files(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| {
            if entry.file_type().is_dir() {
                let name = entry.file_name().to_string_lossy();
                !SKIP_DIRS.contains(&name.as_ref())
            } else {
                true
            }
        })
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.into_path())
        .filter(|path| {
            path.extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ALLOWED_EXTS.contains(&ext.to_lowercase().as_str()))
                .unwrap_or(false)
        })
        .collect()
}

pub struct Scanner {
    min_ms: u64,
    latency_re: Regex,
    secret_rules: Vec<(&'static str, Regex)>,
}

impl Scanner {
    pub fn new(min_ms: u64) -> Result<Self, regex::Error> {
        let latency_re = Regex::new(r"(?P<path>/[A-Za-z0-9_./-]+).*?\b(?P<ms>\d{1,7})\s*ms\b")?;
        let secret_rules = vec![
            ("AWS Access Key ID", Regex::new(r"\bAKIA[0-9A-Z]{16}\b")?),
            ("API Token (sk-...)", Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}\b")?),
            ("GitHub Token (ghp_...)", Regex::new(r"\bghp_[A-Za-z0-9]{20,}\b")?),
            (
                "Private Key Header",
                Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")?,
            ),
        ];

        Ok(Self {
            min_ms,
            latency_re,
            secret_rules,
        })
    }

    pub fn scan_path(&self, root: &Path) -> ScanReport {
        let files = collect_files(root);
        let files_scanned = files.len();

        let (mut slow_endpoints, secrets): (Vec<SlowEndpoint>, Vec<SecretFinding>) = files
            .into_par_iter()
            .filter_map(|path| fs::read_to_string(&path).ok().map(|content| (path, content)))
            .map(|(path, content)| {
                let path_str = path.display().to_string();
                let mut local_slow = Vec::new();
                let mut local_secrets = Vec::new();

                for (idx, line) in content.lines().enumerate() {
                    let line_no = idx + 1;

                    if let Some(caps) = self.latency_re.captures(line) {
                        if let Ok(ms) = caps["ms"].parse::<u64>() {
                            if ms >= self.min_ms {
                                local_slow.push(SlowEndpoint {
                                    file: path_str.clone(),
                                    line: line_no,
                                    endpoint: caps["path"].to_string(),
                                    duration_ms: ms,
                                });
                            }
                        }
                    }

                    for (rule_name, re) in &self.secret_rules {
                        if let Some(m) = re.find(line) {
                            local_secrets.push(SecretFinding {
                                file: path_str.clone(),
                                line: line_no,
                                rule: (*rule_name).to_string(),
                                preview: redact_secret_in_line(line, m.start(), m.end()),
                            });
                        }
                    }
                }

                (local_slow, local_secrets)
            })
            .reduce(
                || (Vec::new(), Vec::new()),
                |(mut acc_slow, mut acc_sec), (slow, sec)| {
                    acc_slow.extend(slow);
                    acc_sec.extend(sec);
                    (acc_slow, acc_sec)
                },
            );

        slow_endpoints.sort_by(|a, b| b.duration_ms.cmp(&a.duration_ms));

        ScanReport {
            files_scanned,
            slow_endpoints,
            secrets,
        }
    }
}

fn redact_secret_in_line(line: &str, start: usize, end: usize) -> String {
    let matched = &line[start..end];
    let masked = if matched.chars().count() > 10 {
        let prefix: String = matched.chars().take(4).collect();
        let suffix: String = matched
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{prefix}****{suffix}")
    } else {
        "****".to_string()
    };

    let mut redacted = String::with_capacity(line.len());
    redacted.push_str(&line[..start]);
    redacted.push_str(&masked);
    redacted.push_str(&line[end..]);

    let trimmed = redacted.trim();
    if trimmed.chars().count() <= 80 {
        trimmed.to_string()
    } else {
        let prefix: String = trimmed.chars().take(77).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("logpulse_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_slow_endpoints_and_redacts_secrets() {
        let dir = unique_temp_dir("scanner");
        let log_file = dir.join("app.log");
        let env_file = dir.join("test.env");

        fs::write(
            &log_file,
            "INFO GET /api/health duration=15ms\nERROR POST /api/checkout duration=1850ms\n",
        )
        .unwrap();
        fs::write(&env_file, "AWS_KEY=AKIA1234567890ABCDEF\n").unwrap();

        let scanner = Scanner::new(1000).unwrap();
        let report = scanner.scan_path(&dir);

        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.slow_endpoints.len(), 1);
        assert_eq!(report.slow_endpoints[0].endpoint, "/api/checkout");
        assert_eq!(report.slow_endpoints[0].duration_ms, 1850);

        assert_eq!(report.secrets.len(), 1);
        assert_eq!(report.secrets[0].rule, "AWS Access Key ID");
        assert!(report.secrets[0].preview.contains("AKIA****CDEF"));
        assert!(!report.secrets[0].preview.contains("1234567890AB"));

        let _ = fs::remove_dir_all(&dir);
    }
}
