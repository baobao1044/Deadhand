//! Deterministic signatures for database, framework and stack-trace errors.

use std::sync::OnceLock;

use regex::Regex;

struct Signature {
    name: &'static str,
    regex: Regex,
}

fn signatures() -> &'static [Signature] {
    static SIGNATURES: OnceLock<Vec<Signature>> = OnceLock::new();
    SIGNATURES.get_or_init(|| {
        let definitions = [
            (
                "mysql_error",
                r"(?i)(SQLSTATE\[[0-9A-Z]{5}\]|You have an error in your SQL syntax|Warning:\s*mysqli?_|MySqlException)",
            ),
            (
                "postgres_error",
                r#"(?i)(PostgreSQL.*ERROR|ERROR:\s+syntax error at or near|pg_query\(\)|PG::SyntaxError|unterminated quoted string)"#,
            ),
            ("oracle_error", r"ORA-\d{4,5}"),
            (
                "sqlite_error",
                r#"(?i)(SQLite3?::|sqlite3\.OperationalError|near ".+": syntax error)"#,
            ),
            (
                "mssql_error",
                r"(?i)(Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|Microsoft\.Data\.SqlClient)",
            ),
            (
                "python_traceback",
                r#"(?i)(Traceback \(most recent call last\)|^\s*File ".+", line \d+)"#,
            ),
            (
                "java_stack",
                r"(?i)(java\.[a-z.]+\.[A-Za-z]+Exception|at [a-z]+\.[a-z0-9.]+\([A-Za-z0-9_]+\.java:\d+\))",
            ),
            (
                "dotnet_stack",
                r"(?i)(System\.[A-Za-z.]+Exception|at .+ in .+\.cs:line \d+)",
            ),
            (
                "php_error",
                r"(?i)(Fatal error:|Warning: include\(|Warning:\s*mysql_|Notice: Undefined)",
            ),
            (
                "node_stack",
                r"(?i)(at Object\.<anonymous>|node_modules/[^\s]+\.js:\d+:\d+)",
            ),
            (
                "ruby_stack",
                r"(?i)(\.rb:\d+:in .+ \([A-Za-z:]+Error\))",
            ),
            (
                "template_error",
                r"(?i)(TemplateSyntaxError|jinja2\.exceptions|Twig\\Error|Freemarker|VelocityException|Handlebars\.Exception)",
            ),
            (
                "debug_mode",
                r"(?i)(DEBUG\s*=\s*True|Stack trace:|X-Debug-Token|Whoops\\Exception)",
            ),
            (
                "generic_exception",
                r"(?i)(Unhandled exception|panic: runtime error|Internal Server Error[^\n]{0,40}stack)",
            ),
        ];
        definitions
            .into_iter()
            .map(|(name, pattern)| Signature {
                name,
                regex: Regex::new(pattern).expect("static signature regex must compile"),
            })
            .collect()
    })
}

/// Returns the first matching signature and the matched text (truncated).
pub fn detect_error(text: &str) -> Option<(&'static str, String)> {
    for signature in signatures() {
        if let Some(found) = signature.regex.find(text) {
            let matched = found.as_str();
            let snippet: String = matched.chars().take(240).collect();
            return Some((signature.name, snippet));
        }
    }
    None
}

/// Returns the byte offset of the first error signature, useful for snippet
/// selection around the anomalous region.
pub fn error_offset(text: &str) -> Option<usize> {
    for signature in signatures() {
        if let Some(found) = signature.regex.find(text) {
            return Some(found.start());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sql_errors() {
        let text = "You have an error in your SQL syntax; check the manual";
        assert_eq!(detect_error(text).unwrap().0, "mysql_error");
    }

    #[test]
    fn detects_python_tracebacks() {
        let text = "Traceback (most recent call last):\n  File \"app.py\", line 4";
        assert_eq!(detect_error(text).unwrap().0, "python_traceback");
    }

    #[test]
    fn normal_text_has_no_signature() {
        assert!(detect_error("Welcome to our shop. Browse products.").is_none());
    }
}
