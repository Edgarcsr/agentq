//! A Model Context Protocol server over stdio: one JSON-RPC message per line.
//! It lets an AI agent scan a project for quantum-vulnerable cryptography and
//! ask why an algorithm is a problem, with the same engine as the other
//! interfaces. Nothing is written to disk.

mod tools;

use serde_json::{Value, json};
use std::io::{BufRead, Write};

const PROTOCOL_VERSION: &str = "2025-06-18";

/// Answers each line of `input` on `output` until the input ends.
pub fn serve(input: impl BufRead, mut output: impl Write) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = respond(&line) {
            writeln!(output, "{response}")?;
            output.flush()?;
        }
    }
    Ok(())
}

/// The response to one message, or `None` for a notification.
pub fn respond(line: &str) -> Option<Value> {
    let Ok(request) = serde_json::from_str::<Value>(line) else {
        return Some(error(Value::Null, -32700, "parse error"));
    };
    let id = request.get("id").cloned()?;
    let params = &request["params"];
    Some(match request["method"].as_str().unwrap_or("") {
        "initialize" => result(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "agentq", "version": env!("CARGO_PKG_VERSION") },
            }),
        ),
        "ping" => result(id, json!({})),
        "tools/list" => result(id, json!({ "tools": tools::list() })),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            result(id, tools::call(name, &params["arguments"]))
        }
        _ => error(id, -32601, "method not found"),
    })
}

fn result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(request: Value) -> Value {
        respond(&request.to_string()).unwrap()
    }

    fn call(name: &str, arguments: Value) -> Value {
        let response = ask(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments },
        }));
        response["result"].clone()
    }

    fn text(result: &Value) -> &str {
        result["content"][0]["text"].as_str().unwrap()
    }

    fn fixture(name: &str) -> String {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap();
        root.join("tests/fixtures").join(name).display().to_string()
    }

    #[test]
    fn initialize_announces_the_tools_capability() {
        let response = ask(json!({ "jsonrpc": "2.0", "id": 7, "method": "initialize" }));
        assert_eq!(response["id"], 7);
        assert_eq!(response["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(response["result"]["capabilities"]["tools"].is_object());
        assert_eq!(response["result"]["serverInfo"]["name"], "agentq");
    }

    #[test]
    fn notifications_get_no_response() {
        let note = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        assert_eq!(respond(&note.to_string()), None);
    }

    #[test]
    fn bad_input_and_unknown_methods_are_json_rpc_errors() {
        assert_eq!(respond("{not json").unwrap()["error"]["code"], -32700);
        let unknown = ask(json!({ "jsonrpc": "2.0", "id": 1, "method": "nope" }));
        assert_eq!(unknown["error"]["code"], -32601);
    }

    #[test]
    fn the_tools_are_listed_with_input_schemas() {
        let response = ask(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
        let tools = response["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["scan", "explain_algorithm"]);
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn scan_returns_the_report_as_json() {
        let result = call("scan", json!({ "path": fixture("node_crypto") }));
        assert_eq!(result["isError"], false);
        let report: Value = serde_json::from_str(text(&result)).unwrap();
        assert_eq!(report["summary"]["findings"], 5);
    }

    #[test]
    fn scan_says_what_was_not_analyzed() {
        let dir = std::env::temp_dir().join(format!("agentq-mcp-skipped-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("main.rs"), "").unwrap();
        std::fs::write(dir.join("video.ts"), [0x47, 0x00, 0xFF]).unwrap();
        let result = call("scan", json!({ "path": dir }));
        std::fs::remove_dir_all(&dir).unwrap();
        let report: Value = serde_json::from_str(text(&result)).unwrap();
        assert_eq!(report["summary"]["languages"]["Rust"]["analyzed"], false);
        assert_eq!(report["unreadable"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn scan_takes_the_mosca_years() {
        let arguments = json!({
            "path": fixture("node_crypto"),
            "hide_safe": true,
            "confidentiality_years": 0,
            "migration_years": 0,
        });
        let result = call("scan", arguments);
        let report: Value = serde_json::from_str(text(&result)).unwrap();
        assert_eq!(report["summary"]["findings"], 4);
        assert!(report["summary"]["by_urgency"]["high"].is_null());
    }

    #[test]
    fn a_missing_directory_is_a_tool_error_not_a_protocol_error() {
        let result = call("scan", json!({ "path": "/no/such/dir" }));
        assert_eq!(result["isError"], true);
        assert!(text(&result).contains("not a directory"));
    }

    #[test]
    fn explain_algorithm_gives_the_nist_status_and_the_alternatives() {
        let result = call("explain_algorithm", json!({ "algorithm": "ecdh" }));
        assert_eq!(result["isError"], false);
        assert!(text(&result).contains("ml-kem"), "{}", text(&result));
        assert!(
            text(&result).contains("Acceptable NIST status"),
            "{}",
            text(&result)
        );
        let unknown = call("explain_algorithm", json!({ "algorithm": "rot13" }));
        assert_eq!(unknown["isError"], true);
    }

    #[test]
    fn an_unknown_tool_is_a_tool_error() {
        assert_eq!(call("nope", json!({}))["isError"], true);
    }
}
