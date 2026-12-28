//! JSON Path: the parts of a document an RFC 9535 path picks.
use std::fmt::Write;

use serde::Serialize;
use serde_json::Value;
use serde_json_path::{JsonPath, NormalizedPath, ParseError, PathElement};
use wasm_bindgen::prelude::*;

/// What the page shows of a path that picks more; `$..*` picks every value of the document.
const SHOWN: usize = 10_000;

#[derive(Serialize)]
struct Picked {
    count: usize,
    shown: usize,
    /// A JSON array of the values, or one path a line.
    text: String,
}

/// The values at `path`, or, with `paths`, where each of them is.
#[wasm_bindgen]
pub fn query_json(json: &str, path: &str, paths: bool) -> Result<JsValue, JsValue> {
    let picked = query(json, path, paths).map_err(|err| JsValue::from_str(&err))?;
    serde_wasm_bindgen::to_value(&picked).map_err(|err| JsValue::from_str(&err.to_string()))
}

fn query(json: &str, path: &str, paths: bool) -> Result<Picked, String> {
    let document: Value = serde_json::from_str(json).map_err(|err| err.to_string())?;
    let path = path.trim();
    // `.name` and `[0]`, as jq and JavaScript write them.
    let rooted = match path.chars().next() {
        Some('.' | '[') => format!("${path}"),
        _ => path.to_string(),
    };
    let added = rooted.chars().count() - path.chars().count();
    let parsed = JsonPath::parse(&rooted).map_err(|err| path_error(&err, added))?;
    let found = parsed.query_located(&document);
    let count = found.len();
    let first = found.into_iter().take(SHOWN);
    let mut text = String::new();
    let shown = count.min(SHOWN);
    if paths {
        for one in first {
            write_place(&mut text, one.location());
            text.push('\n');
        }
    } else if count > 0 {
        let values: Vec<&Value> = first.map(|one| one.node()).collect();
        text = serde_json::to_string_pretty(&values).map_err(|err| err.to_string())?;
    }
    Ok(Picked { count, shown, text })
}

/// RFC 9535, 2.7; the library's own leaves a quote in a name as it is, which ends the name early.
fn write_place(out: &mut String, place: &NormalizedPath) {
    out.push('$');
    for step in place.iter() {
        let name = match step {
            PathElement::Name(name) => name,
            PathElement::Index(index) => {
                let _ = write!(out, "[{index}]");
                continue;
            }
        };
        out.push_str("['");
        for c in name.chars() {
            match c {
                '\'' | '\\' => out.extend(['\\', c]),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                '\0'..='\u{1f}' => {
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
                _ => out.push(c),
            }
        }
        out.push_str("']");
    }
}

fn path_error(err: &ParseError, added: usize) -> String {
    let unknown = err.message().split('\'').nth(1);
    match (err.position(), unknown) {
        (0, _) => "A path starts with $".into(),
        (_, Some(name)) if err.message().ends_with("is not defined") => format!(
            "There is no function {name}: a path knows length, count, value, match and search"
        ),
        (position, _) => format!(
            "The path stops making sense at column {}",
            position + 1 - added
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORE: &str = r#"{"store": {"book": [
        {"title": "Sayings", "price": 8.95, "isbn": 12345678901234567},
        {"title": "Moby Dick", "price": 8.99},
        {"title": "白鯨記", "price": 22.5}
    ], "bicycle": {"color": "red", "price": 399}}}"#;

    fn values(path: &str) -> String {
        let text = query(STORE, path, false).unwrap().text;
        serde_json::from_str::<Value>(&text).unwrap().to_string()
    }

    #[test]
    fn picks_values_in_document_order() {
        assert_eq!(
            values("$.store.book[?@.price < 10].title"),
            r#"["Sayings","Moby Dick"]"#
        );
        assert_eq!(values("$..price"), "[8.95,8.99,22.5,399]");
        assert_eq!(values("$.store.book[-1:].title"), r#"["白鯨記"]"#);
        assert_eq!(values("$.store.book[0].isbn"), "[12345678901234567]");
        assert_eq!(
            values("$.store.book[?search(@.title, 'Dick$')].price"),
            "[8.99]"
        );
    }

    /// People paste what jq or JavaScript would take.
    #[test]
    fn the_root_may_be_left_out() {
        assert_eq!(values(".store.bicycle.color"), r#"["red"]"#);
        assert_eq!(values("['store'].bicycle.color"), r#"["red"]"#);
    }

    #[test]
    fn says_where_each_value_is() {
        let picked = query(STORE, "$..book[1:].title", true).unwrap();
        assert_eq!(picked.count, 2);
        assert_eq!(
            picked.text,
            "$['store']['book'][1]['title']\n$['store']['book'][2]['title']\n"
        );
    }

    /// Where a value is can be asked for again, whatever its name holds.
    #[test]
    fn a_place_leads_back_to_its_value() {
        let json = r#"{"it's": [{"a\\b\n\u0001\"": 7}]}"#;
        let place = query(json, "$..*", true).unwrap().text;
        let last = place.lines().last().unwrap();
        assert_eq!(last, r#"$['it\'s'][0]['a\\b\n\u0001"']"#);
        assert_eq!(query(json, last, false).unwrap().text, "[\n  7\n]");
    }

    #[test]
    fn nothing_there_is_not_an_error() {
        let picked = query(STORE, "$.store.car", false).unwrap();
        assert_eq!((picked.count, picked.text.as_str()), (0, ""));
    }

    /// The column is the one in the text as typed, not in the one with the `$` added.
    #[test]
    fn a_broken_path_says_where() {
        let error = |path| query(STORE, path, false).err().unwrap();
        assert_eq!(error("store"), "A path starts with $");
        assert_eq!(
            error("$.store.book[?@.price <]"),
            "The path stops making sense at column 23"
        );
        assert_eq!(
            error(".store.book[?@.price <]"),
            "The path stops making sense at column 22"
        );
        assert_eq!(
            error("$..book[?size(@.title) > 8]"),
            "There is no function size: a path knows length, count, value, match and search"
        );
    }

    #[test]
    fn a_broken_document_says_where() {
        let error = query("{\"a\": 1,}", "$", false).err().unwrap();
        assert_eq!(error, "trailing comma at line 1 column 9");
    }

    #[test]
    fn a_huge_answer_is_cut_and_says_so() {
        let json = serde_json::to_string(&vec![1; SHOWN + 5]).unwrap();
        let picked = query(&json, "$[*]", true).unwrap();
        assert_eq!((picked.count, picked.shown), (SHOWN + 5, SHOWN));
        assert_eq!(picked.text.lines().count(), SHOWN);
    }
}
