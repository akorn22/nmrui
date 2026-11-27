//! Turn busctl's JSON encoding of `GetSettings` into the raw map `nmrs`
//! returns.
//!
//! Every value in a fixture is `{"type": <signature>, "data": <value>}`. The
//! converter handles exactly the signatures the fixtures use: `s b u i t as
//! au aay ay aau a(ayuay) a(ayuayu) aa{sv} a{ss}`.

#![allow(dead_code)]

use std::{collections::HashMap, str::FromStr};

use nmrs::raw::zvariant::{Array, OwnedValue, Signature, StructureBuilder, Value};
use nmrui::nm::RawSettings;
use serde_json::Value as Json;

/// Load `tests/fixtures/settings/<name>` as a raw settings map.
pub fn load(name: &str) -> RawSettings {
    let path = format!(
        "{}/tests/fixtures/settings/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let json: Json = serde_json::from_str(&text).expect("fixture is valid JSON");

    let mut raw = RawSettings::new();
    for (section, entries) in json.as_object().expect("top-level object") {
        let mut map = HashMap::new();
        for (key, entry) in entries.as_object().expect("section object") {
            let signature = entry["type"].as_str().expect("type string");
            let value = value(signature, &entry["data"]);
            map.insert(
                key.clone(),
                OwnedValue::try_from(value).expect("owned value"),
            );
        }
        raw.insert(section.clone(), map);
    }
    raw
}

/// Build a D-Bus value from its signature and JSON data.
fn value(signature: &str, data: &Json) -> Value<'static> {
    match signature {
        "s" => Value::from(data.as_str().expect("string").to_owned()),
        "b" => Value::from(data.as_bool().expect("bool")),
        "u" => Value::from(data.as_u64().expect("u32") as u32),
        "i" => Value::from(data.as_i64().expect("i32") as i32),
        "t" => Value::from(data.as_u64().expect("u64")),
        "y" => Value::from(data.as_u64().expect("byte") as u8),
        _ if signature.starts_with("a{") => dict(signature, data),
        _ if signature.starts_with('a') => array(&signature[1..], data),
        _ if signature.starts_with('(') => structure(signature, data),
        other => panic!("unsupported signature: {other}"),
    }
}

fn array(element: &str, data: &Json) -> Value<'static> {
    let mut result = Array::new(&Signature::from_str(element).expect("element signature"));
    for item in data.as_array().expect("array") {
        result.append(value(element, item)).expect("array element");
    }
    Value::from(result)
}

fn dict(signature: &str, data: &Json) -> Value<'static> {
    let entries = data.as_object().expect("dictionary");
    if signature == "a{ss}" {
        let map: HashMap<String, String> = entries
            .iter()
            .map(|(key, value)| {
                (
                    key.clone(),
                    value.as_str().expect("string value").to_owned(),
                )
            })
            .collect();
        Value::from(map)
    } else {
        let mut map: HashMap<String, Value<'static>> = HashMap::new();
        for (key, entry) in entries {
            let inner = entry["type"].as_str().expect("variant signature");
            map.insert(key.clone(), value(inner, &entry["data"]));
        }
        Value::from(map)
    }
}

fn structure(signature: &str, data: &Json) -> Value<'static> {
    let rows = data.as_array().expect("structure");
    let fields = match signature {
        "(ayuay)" => vec![
            value("ay", &rows[0]),
            value("u", &rows[1]),
            value("ay", &rows[2]),
        ],
        "(ayuayu)" => vec![
            value("ay", &rows[0]),
            value("u", &rows[1]),
            value("ay", &rows[2]),
            value("u", &rows[3]),
        ],
        other => panic!("unsupported structure: {other}"),
    };
    let mut builder = StructureBuilder::new();
    for field in fields {
        builder = builder.append_field(field);
    }
    Value::from(builder.build().expect("non-empty structure"))
}
