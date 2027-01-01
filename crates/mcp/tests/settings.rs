//! The server starts from the years the user saved, as the other interfaces do.

use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A settings folder of its own for one test, deleted when it ends.
struct Home(PathBuf);

impl Home {
    fn with(name: &str, config: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("agentq-mcp-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), config).unwrap();
        Home(dir)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `margin_years` of every key exchange that `scan` reports.
fn margins(home: &Path, years: Value) -> Vec<i64> {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("tests/fixtures/node_crypto");
    let mut arguments = json!({ "path": project });
    for (name, value) in years.as_object().unwrap() {
        arguments[name] = value.clone();
    }
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "scan", "arguments": arguments },
    });

    let mut server = Command::new(env!("CARGO_BIN_EXE_agentq-mcp"))
        .env("AGENTQ_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to run agentq-mcp");
    // Taking the input closes it at the end of the line, which ends the server.
    writeln!(server.stdin.take().unwrap(), "{request}").unwrap();
    let output = server.wait_with_output().unwrap();
    assert!(output.status.success());

    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    let report: Value = serde_json::from_str(text).unwrap();
    let margins: Vec<i64> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["finding"]["purpose"] == "key_exchange")
        .filter_map(|a| a["margin_years"].as_i64())
        .collect();
    assert!(!margins.is_empty());
    margins
}

#[test]
fn scan_uses_the_saved_years_unless_the_call_gives_others() {
    let none = Home::with("none", "");
    let saved = Home::with(
        "saved",
        "[mosca]\nconfidentiality_years = 0\nmigration_years = 2\n",
    );
    let default = margins(&none.0, json!({}));

    // x + y goes from 10 + 5 to 0 + 2, so the margin is 13 years smaller.
    let expected: Vec<i64> = default.iter().map(|m| m - 13).collect();
    assert_eq!(margins(&saved.0, json!({})), expected);

    // A year in the call wins, and the other one still comes from the file.
    let expected: Vec<i64> = default.iter().map(|m| m - 3).collect();
    assert_eq!(
        margins(&saved.0, json!({ "confidentiality_years": 10 })),
        expected
    );
}
