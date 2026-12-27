use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use std::fs;
use std::path::Path;
use tantivy::collector::TopDocs;
use tantivy::query::QueryParser;
use tantivy::schema::{Field, Schema, TantivyDocument, Value, STORED, TEXT};
use tantivy::{Index, IndexWriter};

use crate::scanner::collect_files;

#[derive(Debug, Serialize)]
pub struct SearchHit {
    pub score: f32,
    pub path: String,
    pub line: String,
    pub body: String,
}

struct Fields {
    path: Field,
    line: Field,
    body: Field,
}

fn build_schema() -> (Schema, Fields) {
    let mut builder = Schema::builder();
    let path = builder.add_text_field("path", TEXT | STORED);
    let line = builder.add_text_field("line", STORED);
    let body = builder.add_text_field("body", TEXT | STORED);
    (builder.build(), Fields { path, line, body })
}

pub fn build_index(source_root: &Path, index_dir: &Path) -> Result<usize> {
    if index_dir.exists() {
        fs::remove_dir_all(index_dir)?;
    }
    fs::create_dir_all(index_dir)?;

    let (schema, fields) = build_schema();
    let index = Index::create_in_dir(index_dir, schema)?;

    // 50 MB buffer budget for Tantivy's indexing threads
    let mut writer: IndexWriter = index.writer(50_000_000)?;
    let files = collect_files(source_root);

    let docs_per_file: Vec<Vec<(String, String, String)>> = files
        .into_par_iter()
        .filter_map(|path| fs::read_to_string(&path).ok().map(|text| (path, text)))
        .map(|(path, text)| {
            let path_str = path.display().to_string();
            text.lines()
                .enumerate()
                .filter(|(_, l)| !l.trim().is_empty())
                .map(|(idx, l)| (path_str.clone(), (idx + 1).to_string(), l.to_string()))
                .collect()
        })
        .collect();

    let mut total_docs = 0usize;
    for file_docs in docs_per_file {
        for (path_val, line_val, body_val) in file_docs {
            let mut doc = TantivyDocument::default();
            doc.add_text(fields.path, &path_val);
            doc.add_text(fields.line, &line_val);
            doc.add_text(fields.body, &body_val);
            writer.add_document(doc)?;
            total_docs += 1;
        }
    }

    writer.commit()?;
    Ok(total_docs)
}

pub fn search_index(index_dir: &Path, query_str: &str, limit: usize) -> Result<Vec<SearchHit>> {
    let index = Index::open_in_dir(index_dir)
        .with_context(|| format!("failed to open index at {}", index_dir.display()))?;
    let (_, fields) = build_schema();

    let reader = index.reader()?;
    let searcher = reader.searcher();

    let query_parser = QueryParser::for_index(&index, vec![fields.body, fields.path]);
    let query = query_parser.parse_query(query_str)?;
    let top_docs = searcher.search(
        &query,
        &TopDocs::with_limit(limit.max(1)).order_by_score(),
    )?;

    let mut hits = Vec::with_capacity(top_docs.len());
    for (score, doc_address) in top_docs {
        let doc: TantivyDocument = searcher.doc(doc_address)?;
        let path = extract_text(&doc, fields.path);
        let line = extract_text(&doc, fields.line);
        let body = extract_text(&doc, fields.body);

        hits.push(SearchHit {
            score,
            path,
            line,
            body,
        });
    }

    Ok(hits)
}

fn extract_text(doc: &TantivyDocument, field: Field) -> String {
    doc.get_first(field)
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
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
    fn builds_and_searches_tantivy_index() {
        let root = unique_temp_dir("index_src");
        let idx_dir = unique_temp_dir("index_db");

        fs::write(
            root.join("service.log"),
            "INFO startup complete\nERROR 500 database timeout on /api/checkout\n",
        )
        .unwrap();

        let count = build_index(&root, &idx_dir).unwrap();
        assert_eq!(count, 2);

        let hits = search_index(&idx_dir, "timeout AND checkout", 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, "2");
        assert!(hits[0].body.contains("database timeout"));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&idx_dir);
    }
}
