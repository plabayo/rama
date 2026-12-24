//! Completion-only LSP transport. Full-document sync, UTF-16 positions.

use rama::{
    error::{BoxError, BoxErrorExt as _},
    roto::Reference,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{BufRead, Read, Write},
};

fn before_cursor<'a>(text: &'a str, position: &Value) -> Option<&'a str> {
    let line = usize::try_from(position["line"].as_u64()?).ok()?;
    let column = usize::try_from(position["character"].as_u64()?).ok()?;
    let start = if line == 0 {
        0
    } else {
        text.match_indices('\n').nth(line - 1)?.0 + 1
    };
    let mut offset = start;
    let mut units = 0;
    for ch in text[start..].chars() {
        if units >= column || matches!(ch, '\r' | '\n') {
            break;
        }
        units += ch.len_utf16();
        offset += ch.len_utf8();
    }
    (units == column).then_some(&text[..offset])
}

fn complete(reference: &Reference, before: &str) -> Vec<Value> {
    let Some(owner) = reference.completion_namespace(before) else {
        return Vec::new();
    };
    if owner.is_empty() {
        return reference
            .modules()
            .map(|(name, doc)| json!({"label": name,"kind":9,"documentation":doc}))
            .collect();
    }
    reference.bindings().filter(|b| b.namespace == owner).filter_map(|b| {
        let (name, _) = b.signature.split_once('(')?;
        let kind = if owner.starts_with(char::is_uppercase) { 2 } else { 3 };
        Some(json!({"label":name, "kind":kind, "detail":b.signature, "documentation":b.description}))
    }).collect()
}

fn read_message(input: &mut impl BufRead) -> Result<Option<Vec<u8>>, BoxError> {
    let mut size = None;
    let mut header = input.by_ref().take(8192);
    loop {
        let mut line = String::new();
        if header.read_line(&mut line)? == 0 {
            if header.limit() == 0 || size.is_some() {
                return Err(BoxError::from_static_str("invalid LSP headers"));
            }
            return Ok(None);
        }
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("Content-Length")
        {
            size = Some(value.trim().parse::<usize>()?);
        }
    }
    let size = size
        .filter(|n| *n <= 16 * 1024 * 1024)
        .ok_or_else(|| BoxError::from_static_str("missing or excessive LSP message length"))?;
    let mut data = vec![0; size];
    input.read_exact(&mut data)?;
    Ok(Some(data))
}

pub(super) fn run(
    reference: &Reference,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), BoxError> {
    let mut buffers = BTreeMap::<String, String>::new();
    let mut shutdown = false;
    let mut retained = 0usize;
    while let Some(frame) = read_message(&mut input)? {
        let Ok(msg) = serde_json::from_slice::<Value>(&frame) else {
            // A complete frame with invalid JSON still leaves us in sync.
            reply(
                &mut output,
                &json!({
                    "jsonrpc": "2.0", "id": null,
                    "error": {"code": -32700, "message": "Parse error"}
                }),
            )?;
            continue;
        };
        let method = msg["method"].as_str().unwrap_or_default();
        let params = &msg["params"];
        let doc = &params["textDocument"];
        let uri = doc["uri"].as_str().unwrap_or_default();
        let id = &msg["id"];
        let result = match method {
            "exit" => break,
            _ if shutdown => Err((-32600, "server shut down")),
            "initialize" => Ok(json!({"capabilities":{
                "textDocumentSync":{"openClose":true,"change":1},
                "completionProvider":{"triggerCharacters":["."]}
            }})),
            "shutdown" => {
                shutdown = true;
                Ok(Value::Null)
            }
            "textDocument/didOpen" | "textDocument/didChange" => {
                let text = if method == "textDocument/didOpen" {
                    &doc["text"]
                } else {
                    &params["contentChanges"][0]["text"]
                };
                // Drop stale content even when the new document exceeds the budget.
                if let Some(old) = buffers.remove(uri) {
                    retained -= old.len() + uri.len();
                }
                if let Some(source) = text.as_str()
                    && buffers.len() < 1024
                    && retained + source.len() + uri.len() <= 64 * 1024 * 1024
                {
                    retained += source.len() + uri.len();
                    buffers.insert(uri.to_owned(), source.to_owned());
                }
                continue;
            }
            "textDocument/didClose" => {
                if let Some(old) = buffers.remove(uri) {
                    retained -= old.len() + uri.len();
                }
                continue;
            }
            "textDocument/completion" => {
                let list = buffers
                    .get(uri)
                    .and_then(|text| before_cursor(text, &params["position"]))
                    .map(|before| complete(reference, before))
                    .unwrap_or_default();
                Ok(Value::Array(list))
            }
            _ => Err((-32601, "method not found")),
        };
        if msg.get("id").is_none() {
            continue;
        }
        let response = match result {
            Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
            Err((code, message)) => {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
            }
        };
        reply(&mut output, &response)?;
    }
    Ok(())
}

fn reply(output: &mut impl Write, response: &Value) -> Result<(), BoxError> {
    let payload = serde_json::to_vec(response)?;
    write!(output, "Content-Length: {}\r\n\r\n", payload.len())?;
    output.write_all(&payload)?;
    output.flush()?;
    Ok(())
}
