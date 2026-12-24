//! Machine-readable exports for the registered host.

use rama::{error::BoxError, roto::Reference};
use serde_json::{Map, Value, json};

pub(super) fn render(reference: &Reference, snippets: bool) -> Result<String, BoxError> {
    let mut symbols = Map::new();
    for binding in reference.bindings() {
        let ns = binding.namespace;
        let sig = binding.signature;
        let Some((name, args)) = sig.split_once('(') else {
            if !snippets {
                symbols.insert(sig.to_owned(), json!({
                    "kind": "type", "description": binding.description, "rust": binding.rustdoc_url(),
                }));
            }
            continue;
        };
        let (args, ret) = args.split_once(')').unwrap_or_default();
        let ret = ret.strip_prefix(" -> ").unwrap_or("()");
        let args = args
            .split(", ")
            .filter_map(|arg| arg.split_once(": "))
            .collect::<Vec<_>>();
        let method = ns.starts_with(char::is_uppercase);
        let id = if ns.is_empty() {
            name.to_owned()
        } else {
            format!("{ns}.{name}")
        };
        let entry = if snippets {
            let prefix = if method { name } else { &id };
            let params = args
                .iter()
                .enumerate()
                .map(|(i, (name, ty))| {
                    let placeholder = format!("${{{}:{name}}}", i + 1);
                    if *ty == "String" {
                        format!("\"{placeholder}\"")
                    } else {
                        placeholder
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            json!({
                "scope": "roto", "prefix": prefix, "body": format!("{prefix}({params})$0"),
                "description": format!("{ns}.{sig} — {}", binding.description),
            })
        } else {
            json!({
                "kind": if method { "method" } else { "function" },
                "namespace": ns, "name": name, "signature": sig,
                "parameters": args.iter().map(|(name, ty)| json!({"name": name, "type": ty})).collect::<Vec<_>>(),
                "result": ret, "description": binding.description, "rust": binding.rustdoc_url(),
            })
        };
        symbols.insert(id, entry);
    }
    let output = if snippets {
        Value::Object(symbols)
    } else {
        json!({
            "schema_version": 1,
            "rama_version": env!("CARGO_PKG_VERSION"),
            "modules": reference.modules().collect::<std::collections::BTreeMap<_,_>>(),
            "symbols": symbols,
        })
    };
    Ok(serde_json::to_string_pretty(&output)?)
}
