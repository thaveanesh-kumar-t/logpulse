mod anomaly;
mod index;
mod report;
mod scanner;
mod web;

use anyhow::Result;
use clap::{Parser, Subcommand};
use scanner::Scanner;
use serde::Serialize;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Parser)]
#[command(
    name = "logpulse",
    version,
    about = "Fast local code & log scanner and full-text indexer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan files in parallel for slow endpoints and potential secrets
    Scan {
        /// Root directory or file path to scan
        path: PathBuf,

        /// Minimum response duration in milliseconds to flag
        #[arg(long, default_value_t = 1000)]
        min_ms: u64,

        /// Print output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Group repeated log error messages into normalized templates
    Errors {
        /// Root directory or file path to inspect
        path: PathBuf,

        /// Maximum number of grouped error templates to display
        #[arg(long, default_value_t = 10)]
        limit: usize,

        /// Print output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Build a local Tantivy full-text search index over files
    Index {
        /// Root directory to index
        path: PathBuf,

        /// Directory where the Tantivy index is stored
        #[arg(long, default_value = ".logpulse-idx")]
        index_dir: PathBuf,

        /// Print output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Search an existing Tantivy index
    Search {
        /// Search query (for example: "timeout" or "body:500 AND body:error")
        query: String,

        /// Directory where the Tantivy index is stored
        #[arg(long, default_value = ".logpulse-idx")]
        index_dir: PathBuf,

        /// Maximum number of search hits to display
        #[arg(long, default_value_t = 20)]
        limit: usize,

        /// Print output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Launch a localhost web dashboard with plain-English insights, solutions, and live search
    Serve {
        /// Root directory or file path to analyze
        path: PathBuf,

        /// Directory where the Tantivy index is stored
        #[arg(long, default_value = ".logpulse-idx")]
        index_dir: PathBuf,

        /// Minimum response duration in milliseconds to flag
        #[arg(long, default_value_t = 1000)]
        min_ms: u64,

        /// Port for the localhost web server
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
}

#[derive(Debug, Serialize)]
struct ErrorsReport<'a> {
    path: String,
    unique_templates: usize,
    elapsed_ms: u128,
    groups: &'a [anomaly::ErrorGroup],
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            min_ms,
            json,
        } => {
            let start = Instant::now();
            let scanner = Scanner::new(min_ms)?;
            let report = scanner.scan_path(&path);
            report::print_scan_report(&report, min_ms, start.elapsed(), json)?;
        }

        Commands::Errors { path, limit, json } => {
            let start = Instant::now();
            let files = scanner::collect_files(&path);
            let groups = anomaly::group_errors_from_paths(&files);
            let elapsed = start.elapsed();

            let effective_limit = limit.max(1);
            let limited_groups: Vec<anomaly::ErrorGroup> =
                groups.iter().take(effective_limit).cloned().collect();

            if json {
                let payload = ErrorsReport {
                    path: path.display().to_string(),
                    unique_templates: groups.len(),
                    elapsed_ms: elapsed.as_millis(),
                    groups: &limited_groups,
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                anomaly::print_error_groups(&path, &groups, effective_limit);
                println!("  \x1b[2mGrouped in    :\x1b[0m \x1b[32m\x1b[1m{:.2?}\x1b[0m\n", elapsed);
            }
        }

        Commands::Index {
            path,
            index_dir,
            json,
        } => {
            let start = Instant::now();
            let doc_count = index::build_index(&path, &index_dir)?;
            report::print_index_report(&index_dir, doc_count, start.elapsed(), json)?;
        }

        Commands::Search {
            query,
            index_dir,
            limit,
            json,
        } => {
            let start = Instant::now();
            let hits = index::search_index(&index_dir, &query, limit)?;
            report::print_search_report(&query, &hits, start.elapsed(), json)?;
        }

        Commands::Serve {
            path,
            index_dir,
            min_ms,
            port,
        } => {
            web::serve_dashboard(&path, &index_dir, min_ms, port)?;
        }
    }

    Ok(())
}
