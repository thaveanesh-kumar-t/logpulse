use rayon::prelude::*;
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize)]
pub struct ErrorGroup {
    pub template: String,
    pub count: usize,
    pub sample_file: String,
    pub sample_line: usize,
    pub sample_raw: String,
}

static ERROR_HINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(error|err|fatal|panic|exception|timeout|5\d\d)\b")
        .expect("valid error hint regex")
});

static TIMESTAMP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
        .expect("valid timestamp regex")
});

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
        .expect("valid uuid regex")
});

static HEX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{16,}\b").expect("valid hex regex")
});

static DURATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d+(?:\.\d+)?\s*(?:ms|s|us|ns)\b").expect("valid duration regex")
});

static NUMBER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d+\b").expect("valid number regex")
});

/// Collapses variable tokens so identical error shapes group together.
pub fn normalize_log_message(line: &str) -> String {
    let s = TIMESTAMP_RE.replace_all(line, "<ts>");
    let s = UUID_RE.replace_all(&s, "<uuid>");
    let s = HEX_RE.replace_all(&s, "<hex>");
    let s = DURATION_RE.replace_all(&s, "<dur>");
    let s = NUMBER_RE.replace_all(&s, "<num>");

    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn collect_groups_from_content(file: &str, content: &str) -> HashMap<String, ErrorGroup> {
    let mut local: HashMap<String, ErrorGroup> = HashMap::new();

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !ERROR_HINT_RE.is_match(trimmed) {
            continue;
        }

        let template = normalize_log_message(trimmed);
        let line_no = idx + 1;

        local
            .entry(template.clone())
            .and_modify(|grp| grp.count += 1)
            .or_insert_with(|| ErrorGroup {
                template,
                count: 1,
                sample_file: file.to_string(),
                sample_line: line_no,
                sample_raw: truncate_sample(trimmed, 100),
            });
    }

    local
}

fn merge_group_maps(
    mut acc: HashMap<String, ErrorGroup>,
    other: HashMap<String, ErrorGroup>,
) -> HashMap<String, ErrorGroup> {
    for (template, grp) in other {
        acc.entry(template)
            .and_modify(|existing| existing.count += grp.count)
            .or_insert(grp);
    }
    acc
}

/// Scans file paths in parallel using Rayon and groups repeated error templates.
pub fn group_errors_from_paths(paths: &[PathBuf]) -> Vec<ErrorGroup> {
    let merged = paths
        .par_iter()
        .filter_map(|p| {
            std::fs::read_to_string(p)
                .ok()
                .map(|c| (p.display().to_string(), c))
        })
        .map(|(file, content)| collect_groups_from_content(&file, &content))
        .reduce(HashMap::new, merge_group_maps);

    let mut result: Vec<ErrorGroup> = merged.into_values().collect();
    result.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.template.cmp(&b.template)));
    result
}

pub fn print_error_groups(root: &Path, groups: &[ErrorGroup], limit: usize) {
    println!("\x1b[36m\x1b[1m╔══════════════════════════════════════════════════════════════════╗\x1b[0m");
    println!("\x1b[36m\x1b[1m║\x1b[0m\x1b[1m  LOGPULSE  ·  Grouped Error Templates                           \x1b[0m\x1b[36m\x1b[1m║\x1b[0m");
    println!("\x1b[36m\x1b[1m╚══════════════════════════════════════════════════════════════════╝\x1b[0m");
    println!(
        "  \x1b[2mSource        :\x1b[0m {}\n  \x1b[2mUnique shapes :\x1b[0m \x1b[1m{}\x1b[0m\n",
        root.display(),
        groups.len()
    );

    if groups.is_empty() {
        println!("  \x1b[32m✓ No error-like log lines found.\x1b[0m");
        return;
    }

    for grp in groups.iter().take(limit) {
        let color = if grp.count >= 50 { "\x1b[31m" } else { "\x1b[33m" };
        println!("  {color}\x1b[1m[{:>5}x]\x1b[0m {}", grp.count, grp.template);
        println!(
            "           \x1b[2msample ({}:{}): {}\x1b[0m",
            grp.sample_file, grp.sample_line, grp.sample_raw
        );
    }
}

fn truncate_sample(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn groups_repeated_errors_with_variable_ids() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("logpulse_anomaly_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("err.log");

        fs::write(
            &file,
            "[ERROR] req=550e8400-e29b-41d4-a716-446655440000 duration=1200ms timeout\n\
             [ERROR] req=123e4567-e89b-12d3-a456-426614174000 duration=2450ms timeout\n\
             [INFO] normal health check\n",
        )
        .unwrap();

        let groups = group_errors_from_paths(&[file]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count, 2);
        assert_eq!(
            groups[0].template,
            "[ERROR] req=<uuid> duration=<dur> timeout"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
