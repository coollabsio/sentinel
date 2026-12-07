use std::io::{BufRead, Write};

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    {
        {
            let parser = woothee::parser::Parser::new();
            for line in stdin.lock().lines() {
                let line = line.unwrap();
                let r = match parser.parse(&line) {
                    Some(r) => serde_json::json!({
                        "name": r.name, "category": r.category, "os": r.os,
                        "os_version": r.os_version, "browser_type": r.browser_type,
                        "version": r.version, "vendor": r.vendor,
                    }),
                    None => serde_json::Value::Null,
                };
                let v = serde_json::json!({"ua": line, "result": r});
                writeln!(out, "{v}").unwrap();
            }
        }
    }
}
