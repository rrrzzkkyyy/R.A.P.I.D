use pyo3::prelude::*;
use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::fs;

type LogRecord = (String, String, u16, String, String);

#[pyfunction]
#[pyo3(signature = (path, threats_only = true))]
fn scan_and_classify_logs(
    path: String,
    threats_only: bool,
) -> PyResult<(usize, HashMap<String, usize>, Vec<LogRecord>)> {
    let content = fs::read_to_string(&path)
        .map_err(|e| pyo3::exceptions::PyIOError::new_err(e.to_string()))?;

    let log_re = Regex::new(r#"^(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})"#).unwrap();
    let canary_re = Regex::new(r"(?i)(/\.env|/backup\.sql|/admin-debug|/phpmyadmin)").unwrap();
    let sqli_re = Regex::new(r"(?i)(union\s+select|or\s+1=1|drop\s+table|--|')").unwrap();
    let traversal_re = Regex::new(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)").unwrap();

    let (total_parsed, counts, records) = content
        .par_lines()
        .fold(
            || (0usize, HashMap::<String, usize>::new(), Vec::<LogRecord>::new()),
            |(mut total, mut local_counts, mut local_recs), line| {
                if let Some(caps) = log_re.captures(line) {
                    let request = &caps[3];
                    let status: u16 = caps[4].parse().unwrap_or(0);

                    let kategori = if canary_re.is_match(request) {
                        "CANARY_TRAP"
                    } else if sqli_re.is_match(request) {
                        "SQL_INJECTION"
                    } else if traversal_re.is_match(request) {
                        "PATH_TRAVERSAL"
                    } else if status == 401 || status == 403 {
                        "AUTH_FAILURE"
                    } else {
                        "NORMAL"
                    };

                    total += 1;
                    *local_counts.entry(kategori.to_string()).or_insert(0) += 1;

                    if !threats_only || kategori != "NORMAL" {
                        local_recs.push((
                            caps[1].to_string(),
                            caps[2].to_string(),
                            status,
                            request.to_string(),
                            kategori.to_string(),
                        ));
                    }
                }
                (total, local_counts, local_recs)
            },
        )
        .reduce(
            || (0usize, HashMap::new(), Vec::new()),
            |(t1, mut c1, mut r1), (t2, c2, mut r2)| {
                for (k, v) in c2 {
                    *c1.entry(k).or_insert(0) += v;
                }
                r1.append(&mut r2);
                (t1 + t2, c1, r1)
            },
        );

    Ok((total_parsed, counts, records))
}

#[pymodule]
fn rapid_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan_and_classify_logs, m)?)?;
    Ok(())
}