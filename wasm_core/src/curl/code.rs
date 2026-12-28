//! The languages a request is written in. Nothing here is shown as a message, so
//! scripts/check-i18n.mjs leaves this file out; what the page says is in `notes` of curl.rs.
use std::fmt::Write;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{Body, Part, Request, notes};

type Writer = fn(&Request, &mut Vec<String>) -> String;

pub(super) const LANGUAGES: &[(&str, Writer)] = &[
    ("javascript", javascript),
    ("python", python),
    ("go", go),
    ("rust", rust),
    ("swift", swift),
    ("java", java),
    ("csharp", csharp),
    ("php", php),
    ("ruby", ruby),
];

/// A string literal: `quote`, and inside it whatever `escape` writes for a character.
fn quoted(text: &str, quote: char, escape: impl Fn(char) -> Option<String>) -> String {
    let mut out = String::from(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if c == quote => out.extend(['\\', c]),
            c => match escape(c) {
                Some(written) => out.push_str(&written),
                None => out.push(c),
            },
        }
    }
    out.push(quote);
    out
}

/// `\n`, `\r` and `\t` as everywhere, and the other control characters as `hex` writes them.
fn escaped(text: &str, quote: char, hex: fn(u32) -> String) -> String {
    quoted(text, quote, |c| match c {
        '\n' => Some("\\n".into()),
        '\r' => Some("\\r".into()),
        '\t' => Some("\\t".into()),
        c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => Some(hex(c.into())),
        _ => None,
    })
}

fn js(text: &str) -> String {
    escaped(text, '\'', |code| format!("\\u{code:04x}"))
}

/// Text that reads better raw: it has quotes or backslashes and no character that needs an escape.
fn raw_is_better(text: &str) -> bool {
    text.contains(['"', '\\']) && !text.contains(|c: char| c.is_control() && c != '\n')
}

fn go_string(text: &str) -> String {
    if raw_is_better(text) && !text.contains('`') {
        return format!("`{text}`");
    }
    escaped(text, '"', |code| format!("\\u{code:04x}"))
}

/// `r#"…"#` with as many # as the text needs, and Swift's `#"…"#`.
fn hashed(text: &str, prefix: &str) -> String {
    let mut hashes = "#".to_string();
    while text.contains(&format!("\"{hashes}")) || text.contains(&format!("\\{hashes}")) {
        hashes.push('#');
    }
    format!("{prefix}{hashes}\"{text}\"{hashes}")
}

fn rust_string(text: &str) -> String {
    if raw_is_better(text) {
        return hashed(text, "r");
    }
    escaped(text, '"', |code| format!("\\u{{{code:x}}}"))
}

fn swift_string(text: &str) -> String {
    if raw_is_better(text) && !text.contains('\n') {
        return hashed(text, "");
    }
    escaped(text, '"', |code| format!("\\u{{{code:x}}}"))
}

fn java_string(text: &str) -> String {
    escaped(text, '"', |code| format!("\\u{code:04x}"))
}

fn csharp_string(text: &str) -> String {
    let edges = text.starts_with('"') || text.ends_with('"');
    if raw_is_better(text) && !edges && !text.contains('\n') && !text.contains("\"\"\"") {
        return format!("\"\"\"{text}\"\"\"");
    }
    escaped(text, '"', |code| format!("\\u{code:04x}"))
}

/// Single quotes, which know only `\\` and `\'`; double ones, where `value` starts a value,
/// for what a copy or the parser would change.
fn php_or_ruby(text: &str, value: char, hex: fn(u32) -> String) -> String {
    if text.contains(|c: char| c.is_control() && c != '\n') {
        let mark = format!("\\{value}");
        return escaped(text, '"', hex).replace(value, &mark);
    }
    quoted(text, '\'', |_| None)
}

fn php_string(text: &str) -> String {
    php_or_ruby(text, '$', |code| format!("\\u{{{code:x}}}"))
}

fn ruby_string(text: &str) -> String {
    php_or_ruby(text, '#', |code| format!("\\u{code:04x}"))
}

fn basic(user: &str, password: &str) -> String {
    STANDARD.encode(format!("{user}:{password}"))
}

/// The body as JSON, when it says it is and nothing is lost by reading it.
fn json_body(request: &Request) -> Option<Value> {
    let Body::Text(text) = &request.body else {
        return None;
    };
    let kind = header(request, "content-type")?;
    let long_number = text
        .split(|c: char| !c.is_ascii_digit())
        .any(|digits| digits.len() > 15);
    if long_number || !kind.to_ascii_lowercase().contains("json") {
        return None;
    }
    serde_json::from_str(text).ok()
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    let mut headers = request.headers.iter();
    headers
        .find(|(other, _)| other.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The headers without the one a library writes itself, because only it knows the boundary.
fn headers(request: &Request) -> impl Iterator<Item = &(String, String)> {
    let form = matches!(request.body, Body::Form(_));
    let headers = request.headers.iter();
    headers.filter(move |(name, _)| !(form && name.eq_ignore_ascii_case("content-type")))
}

/// The address with what the strict readers refuse, or escape twice, written as %XX.
fn strict_url(url: &str) -> String {
    let host = url.find("://").map_or(0, |at| at + 3);
    let end = url[host..].find(['/', '?', '#']);
    // The brackets of an IPv6 host stay.
    let (host, rest) = url.split_at(end.map_or(url.len(), |at| host + at));
    let mut out = host.to_string();
    for (at, c) in rest.char_indices() {
        let escaped = |text: &str| {
            let two = text.as_bytes().get(1..3);
            two.is_some_and(|two| two.iter().all(u8::is_ascii_hexdigit))
        };
        if " \"<>[\\]^`{|}".contains(c) || !c.is_ascii() || (c == '%' && !escaped(&rest[at..])) {
            for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                let _ = write!(out, "%{byte:02X}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Every line after the first moved in by `by`.
fn indented(text: &str, by: usize) -> String {
    text.replace('\n', &format!("\n{}", " ".repeat(by)))
}

fn file_name(part: &Part) -> &str {
    let last = part.value.rsplit(['/', '\\']).next();
    part.file_name
        .as_deref()
        .unwrap_or(last.unwrap_or(&part.value))
}

fn is_head(request: &Request) -> bool {
    request.method == "HEAD"
}

// ---- JavaScript ----

fn javascript(request: &Request, notes: &mut Vec<String>) -> String {
    let mut code = String::new();
    let mut options = String::new();
    if request.method != "GET" {
        let _ = writeln!(options, "  method: {},", js(&request.method));
    }
    let mut lines = String::new();
    for (name, value) in headers(request) {
        if name.eq_ignore_ascii_case("host") {
            notes.push(notes::refused(name, "fetch"));
            continue;
        }
        let _ = writeln!(lines, "    {}: {},", js(name), js(value));
    }
    if let Some((user, password)) = &request.auth {
        let login = format!("{user}:{password}");
        // btoa takes Latin-1 only.
        let value = if login.is_ascii() {
            format!("'Basic ' + btoa({})", js(&login))
        } else {
            js(&format!("Basic {}", basic(user, password)))
        };
        let _ = writeln!(lines, "    'Authorization': {value},");
    }
    if !lines.is_empty() {
        let _ = writeln!(options, "  headers: {{\n{lines}  }},");
    }
    let mut files = false;
    match &request.body {
        Body::None => {}
        Body::Text(text) => {
            let body = match json_body(request) {
                Some(json) => {
                    let json = serde_json::to_string_pretty(&json).unwrap_or_default();
                    format!("JSON.stringify({})", indented(&json, 2))
                }
                // A string body brings a type of its own.
                None if header(request, "content-type").is_none() => {
                    format!("new TextEncoder().encode({})", js(text))
                }
                None => js(text),
            };
            let _ = writeln!(options, "  body: {body},");
        }
        Body::File(path) => {
            files = true;
            let _ = writeln!(options, "  body: await readFile({}),", js(path));
        }
        Body::Form(parts) => {
            code.push_str("const form = new FormData();\n");
            for part in parts {
                let name = js(&part.name);
                let kind = part.mime.as_ref();
                let kind = kind.map_or(String::new(), |mime| format!(", {{ type: {} }}", js(mime)));
                let _ = if part.is_file {
                    files = true;
                    let (path, file) = (js(&part.value), js(file_name(part)));
                    let file = format!("new File([await readFile({path})], {file}{kind})");
                    writeln!(code, "form.append({name}, {file});")
                } else if part.mime.is_some() {
                    notes.push(notes::part_as_file(&part.name, "FormData"));
                    let text = js(&part.value);
                    writeln!(code, "form.append({name}, new Blob([{text}]{kind}));")
                } else {
                    writeln!(code, "form.append({name}, {});", js(&part.value))
                };
            }
            code.push('\n');
            options.push_str("  body: form,\n");
        }
    }
    if let Some(seconds) = request.timeout {
        let _ = writeln!(
            options,
            "  signal: AbortSignal.timeout({}),",
            (seconds * 1000.0).round()
        );
    }
    if files {
        code.insert_str(0, "import { readFile } from 'node:fs/promises';\n\n");
    }
    let url = js(&request.url);
    let _ = if options.is_empty() {
        writeln!(code, "const response = await fetch({url});")
    } else {
        writeln!(
            code,
            "const response = await fetch({url}, {{\n{options}}});"
        )
    };
    code.push_str(if is_head(request) {
        "console.log(response.status, Object.fromEntries(response.headers));\n"
    } else {
        "console.log(await response.text());\n"
    });
    if request.insecure {
        notes.push(notes::insecure("fetch"));
    }
    if request.method == "GET" && request.body != Body::None {
        notes.push(notes::GET_BODY.into());
    }
    code
}

// ---- Python ----

fn python_value(value: &Value, depth: usize) -> String {
    let pad = "    ".repeat(depth + 1);
    let end = "    ".repeat(depth);
    match value {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => js(text),
        Value::Array(items) if items.is_empty() => "[]".into(),
        Value::Object(items) if items.is_empty() => "{}".into(),
        Value::Array(items) => {
            let items = items.iter();
            let lines = items.map(|item| format!("{pad}{},\n", python_value(item, depth + 1)));
            format!("[\n{}{end}]", lines.collect::<String>())
        }
        Value::Object(items) => {
            let items = items.iter();
            let lines = items.map(|(name, item)| {
                format!("{pad}{}: {},\n", js(name), python_value(item, depth + 1))
            });
            format!("{{\n{}{end}}}", lines.collect::<String>())
        }
    }
}

fn python(request: &Request, _: &mut Vec<String>) -> String {
    let mut code = String::from("import requests\n\n");
    let method = request.method.as_str();
    let known = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&method);
    let _ = if known {
        writeln!(code, "response = requests.{}(", method.to_lowercase())
    } else {
        writeln!(code, "response = requests.request(\n    {},", js(method))
    };
    let _ = writeln!(code, "    {},", js(&strict_url(&request.url)));
    let mut lines = String::new();
    for (name, value) in headers(request) {
        // http.client writes a header as Latin-1.
        let encoded = if value.is_ascii() { "" } else { ".encode()" };
        let _ = writeln!(lines, "        {}: {}{encoded},", js(name), js(value));
    }
    if !lines.is_empty() {
        let _ = writeln!(code, "    headers={{\n{lines}    }},");
    }
    match &request.body {
        Body::None => {}
        Body::Text(text) => {
            let _ = match json_body(request) {
                Some(json) => writeln!(code, "    json={},", python_value(&json, 1)),
                None if text.is_ascii() => writeln!(code, "    data={},", js(text)),
                None => writeln!(code, "    data={}.encode(),", js(text)),
            };
        }
        Body::File(path) => {
            let _ = writeln!(code, "    data=open({}, 'rb'),", js(path));
        }
        Body::Form(parts) => {
            code.push_str("    files=[\n");
            for part in parts {
                let value = if part.is_file {
                    let (file, path) = (js(file_name(part)), js(&part.value));
                    format!("{file}, open({path}, 'rb')")
                } else {
                    format!("None, {}", js(&part.value))
                };
                let mime = part.mime.as_ref();
                let mime = mime.map_or(String::new(), |mime| format!(", {}", js(mime)));
                let _ = writeln!(code, "        ({}, ({value}{mime})),", js(&part.name));
            }
            code.push_str("    ],\n");
        }
    }
    if let Some((user, password)) = &request.auth {
        let encoded = |text: &str| {
            let encode = if text.is_ascii() { "" } else { ".encode()" };
            format!("{}{encode}", js(text))
        };
        let _ = writeln!(code, "    auth=({}, {}),", encoded(user), encoded(password));
    }
    if let Some(seconds) = request.timeout {
        let _ = writeln!(code, "    timeout={seconds},");
    }
    if request.insecure {
        code.push_str("    verify=False,\n");
    }
    code.push_str(")\n");
    code.push_str(if is_head(request) {
        "print(response.status_code, dict(response.headers))\n"
    } else {
        "print(response.text)\n"
    });
    code
}

// ---- Go ----

fn go(request: &Request, _: &mut Vec<String>) -> String {
    const CHECK: &str = "\tif err != nil {\n\t\tlog.Fatal(err)\n\t}\n";
    let mut imports = vec!["fmt", "log", "net/http"];
    let mut code = String::new();
    let mut body = "nil";
    let mut form = false;
    match &request.body {
        Body::None => {}
        Body::Text(text) => {
            imports.push("strings");
            body = "body";
            let _ = writeln!(code, "\tbody := strings.NewReader({})", go_string(text));
        }
        Body::File(path) => {
            imports.push("os");
            body = "body";
            let _ = writeln!(
                code,
                "\tbody, err := os.Open({})\n{CHECK}\tdefer body.Close()",
                go_string(path)
            );
        }
        Body::Form(parts) => {
            form = true;
            imports.extend(["bytes", "mime/multipart"]);
            body = "&body";
            code.push_str("\tvar body bytes.Buffer\n\tform := multipart.NewWriter(&body)\n");
            for part in parts {
                let name = go_string(&part.name);
                if !part.is_file && part.mime.is_none() {
                    let _ = writeln!(
                        code,
                        "\tform.WriteField({name}, {})",
                        go_string(&part.value)
                    );
                    continue;
                }
                code.push_str("\t{\n");
                if let Some(mime) = &part.mime {
                    imports.push("net/textproto");
                    let mut disposition = format!("form-data; name=\"{}\"", part.name);
                    if part.is_file {
                        let _ = write!(disposition, "; filename=\"{}\"", file_name(part));
                    }
                    let _ = writeln!(
                        code,
                        "\t\tpart, err := form.CreatePart(textproto.MIMEHeader{{\n\t\t\t\"Content-Disposition\": {{{}}},\n\t\t\t\"Content-Type\":        {{{}}},\n\t\t}})",
                        go_string(&disposition),
                        go_string(mime)
                    );
                } else {
                    let file = go_string(file_name(part));
                    let _ = writeln!(code, "\t\tpart, err := form.CreateFormFile({name}, {file})");
                }
                let check = indent_tab(CHECK);
                code.push_str(&check);
                imports.push("io");
                if part.is_file {
                    imports.push("os");
                    let path = go_string(&part.value);
                    let _ = writeln!(
                        code,
                        "\t\tfile, err := os.Open({path})\n{check}\t\tdefer file.Close()\n\t\tif _, err := io.Copy(part, file); err != nil {{\n\t\t\tlog.Fatal(err)\n\t\t}}"
                    );
                } else {
                    let text = go_string(&part.value);
                    let _ = writeln!(code, "\t\tio.WriteString(part, {text})");
                }
                code.push_str("\t}\n");
            }
            code.push_str("\tform.Close()\n\n");
        }
    }
    let _ = writeln!(
        code,
        "\treq, err := http.NewRequest({}, {}, {body})\n{CHECK}",
        go_string(&request.method),
        go_string(&request.url)
    );
    code.pop();
    if form {
        code.push_str("\treq.Header.Set(\"Content-Type\", form.FormDataContentType())\n");
    }
    for (name, value) in headers(request) {
        let _ = if name.eq_ignore_ascii_case("host") {
            writeln!(code, "\treq.Host = {}", go_string(value))
        } else {
            writeln!(
                code,
                "\treq.Header.Set({}, {})",
                go_string(name),
                go_string(value)
            )
        };
    }
    if let Some((user, password)) = &request.auth {
        let (user, password) = (go_string(user), go_string(password));
        let _ = writeln!(code, "\treq.SetBasicAuth({user}, {password})");
    }
    code.push('\n');
    let mut client = Vec::new();
    if let Some(seconds) = request.timeout {
        imports.push("time");
        let (count, unit) = if seconds.fract() == 0.0 {
            (seconds, "Second")
        } else {
            ((seconds * 1000.0).round(), "Millisecond")
        };
        client.push(format!("Timeout: {count} * time.{unit}"));
    }
    if request.insecure {
        imports.push("crypto/tls");
        client.push(
            "Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}"
                .into(),
        );
    }
    let client = match client.as_slice() {
        [] => "http.DefaultClient".to_string(),
        [one] => {
            let _ = writeln!(code, "\tclient := &http.Client{{{one}}}");
            "client".into()
        }
        options => {
            let mut lines = String::new();
            for option in options {
                let (name, value) = option.split_once(' ').unwrap_or((option, ""));
                let _ = writeln!(lines, "\t\t{name:<10} {value},");
            }
            let _ = writeln!(code, "\tclient := &http.Client{{\n{lines}\t}}");
            "client".into()
        }
    };
    let _ = writeln!(
        code,
        "\tresp, err := {client}.Do(req)\n{CHECK}\tdefer resp.Body.Close()"
    );
    if is_head(request) {
        code.push_str("\tfmt.Println(resp.Status, resp.Header)\n");
    } else {
        imports.push("io");
        let _ = writeln!(
            code,
            "\n\tdata, err := io.ReadAll(resp.Body)\n{CHECK}\tfmt.Println(string(data))"
        );
    }
    imports.sort_unstable();
    imports.dedup();
    let imports: String = imports
        .iter()
        .map(|name| format!("\t\"{name}\"\n"))
        .collect();
    format!("package main\n\nimport (\n{imports})\n\nfunc main() {{\n{code}}}\n")
}

fn indent_tab(text: &str) -> String {
    text.lines().map(|line| format!("\t{line}\n")).collect()
}

// ---- Rust ----

fn rust(request: &Request, _: &mut Vec<String>) -> String {
    let mut uses = vec!["use reqwest::blocking::Client;"];
    let mut features = "blocking".to_string();
    let mut before = String::new();
    let mut calls = String::new();
    for (name, value) in headers(request) {
        let (name, value) = (rust_string(name), rust_string(value));
        let _ = writeln!(calls, "        .header({name}, {value})");
    }
    if let Some((user, password)) = &request.auth {
        let (user, password) = (rust_string(user), rust_string(password));
        let _ = writeln!(calls, "        .basic_auth({user}, Some({password}))");
    }
    match &request.body {
        Body::None => {}
        Body::Text(text) => {
            let _ = writeln!(calls, "        .body({})", rust_string(text));
        }
        Body::File(path) => {
            uses.push("use std::fs::File;");
            let _ = writeln!(calls, "        .body(File::open({})?)", rust_string(path));
        }
        Body::Form(parts) => {
            features.push_str(",multipart");
            before.push_str("    let form = Form::new()");
            let mut made = false;
            for part in parts {
                let (name, value) = (rust_string(&part.name), rust_string(&part.value));
                let named = part.file_name.is_some() || part.mime.is_some();
                let _ = if part.is_file && !named {
                    write!(before, "\n        .file({name}, {value})?")
                } else if !named {
                    write!(before, "\n        .text({name}, {value})")
                } else {
                    made = true;
                    let mut piece = if part.is_file {
                        format!("Part::file({value})?")
                    } else {
                        format!("Part::text({value})")
                    };
                    if let Some(file) = &part.file_name {
                        let _ = write!(piece, ".file_name({})", rust_string(file));
                    }
                    if let Some(mime) = &part.mime {
                        let _ = write!(piece, ".mime_str({})?", rust_string(mime));
                    }
                    write!(before, "\n        .part({name}, {piece})")
                };
            }
            uses.push(if made {
                "use reqwest::blocking::multipart::{Form, Part};"
            } else {
                "use reqwest::blocking::multipart::Form;"
            });
            before.push_str(";\n");
            calls.push_str("        .multipart(form)\n");
        }
    }
    let mut builder = String::new();
    if let Some(seconds) = request.timeout {
        uses.push("use std::time::Duration;");
        let _ = if seconds.fract() == 0.0 {
            writeln!(builder, "        .timeout(Duration::from_secs({seconds}))")
        } else {
            writeln!(
                builder,
                "        .timeout(Duration::from_secs_f64({seconds}))"
            )
        };
    }
    if request.insecure {
        builder.push_str("        .danger_accept_invalid_certs(true)\n");
    }
    let client = if builder.is_empty() {
        "Client::new()".to_string()
    } else {
        format!("Client::builder()\n{builder}        .build()?")
    };
    let url = rust_string(&request.url);
    let start = match request.method.as_str() {
        method @ ("GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD") => {
            format!("{}({url})", method.to_lowercase())
        }
        method => {
            let method = rust_string(method);
            format!("request({method}.parse()?, {url})")
        }
    };
    let print = if is_head(request) {
        "    println!(\"{} {:#?}\", response.status(), response.headers());"
    } else {
        "    println!(\"{}\", response.text()?);"
    };
    uses.sort_unstable();
    format!(
        "// cargo add reqwest --features {features}\n{}\n\nfn main() -> Result<(), Box<dyn std::error::Error>> {{\n    let client = {client};\n{before}    let response = client\n        .{start}\n{calls}        .send()?;\n{print}\n    Ok(())\n}}\n",
        uses.join("\n")
    )
}

// ---- Swift ----

fn swift(request: &Request, notes: &mut Vec<String>) -> String {
    let url = swift_string(&strict_url(&request.url));
    let mut code =
        format!("import Foundation\n\nvar request = URLRequest(url: URL(string: {url})!)\n");
    if request.method != "GET" {
        let _ = writeln!(
            code,
            "request.httpMethod = {}",
            swift_string(&request.method)
        );
    }
    if let Some(seconds) = request.timeout {
        let _ = writeln!(code, "request.timeoutInterval = {seconds}");
    }
    for (name, value) in headers(request) {
        let (name, value) = (swift_string(name), swift_string(value));
        let _ = writeln!(
            code,
            "request.setValue({value}, forHTTPHeaderField: {name})"
        );
    }
    if let Some((user, password)) = &request.auth {
        let login = swift_string(&format!("{user}:{password}"));
        let _ = writeln!(
            code,
            "let login = Data({login}.utf8).base64EncodedString()\nrequest.setValue(\"Basic \\(login)\", forHTTPHeaderField: \"Authorization\")"
        );
    }
    match &request.body {
        Body::None => {}
        Body::Text(text) => {
            if header(request, "content-type").is_none() {
                notes.push(notes::own_type("URLSession"));
            }
            let _ = writeln!(code, "request.httpBody = Data({}.utf8)", swift_string(text));
        }
        Body::File(path) => {
            let path = swift_string(path);
            let _ = writeln!(
                code,
                "request.httpBody = try Data(contentsOf: URL(fileURLWithPath: {path}))"
            );
        }
        Body::Form(parts) => {
            code.push_str("\nlet boundary = UUID().uuidString\nvar body = Data()\n");
            for part in parts {
                let head = part_head(part, |text| {
                    let quoted = escaped(text, '"', |code| format!("\\u{{{code:x}}}"));
                    quoted[1..quoted.len() - 1].to_string()
                });
                let _ = writeln!(
                    code,
                    "body.append(Data(\"--\\(boundary)\\r\\n{head}\".utf8))"
                );
                let value = swift_string(&part.value);
                let _ = if part.is_file {
                    writeln!(
                        code,
                        "body.append(try Data(contentsOf: URL(fileURLWithPath: {value})))"
                    )
                } else {
                    writeln!(code, "body.append(Data({value}.utf8))")
                };
                code.push_str("body.append(Data(\"\\r\\n\".utf8))\n");
            }
            code.push_str(
                "body.append(Data(\"--\\(boundary)--\\r\\n\".utf8))\nrequest.setValue(\"multipart/form-data; boundary=\\(boundary)\", forHTTPHeaderField: \"Content-Type\")\nrequest.httpBody = body\n",
            );
        }
    }
    code.push_str(if is_head(request) {
        "\nlet (_, response) = try await URLSession.shared.data(for: request)\nprint(response)\n"
    } else {
        "\nlet (data, _) = try await URLSession.shared.data(for: request)\nprint(String(decoding: data, as: UTF8.self))\n"
    });
    if request.insecure {
        notes.push(notes::insecure("URLSession"));
    }
    code
}

/// The head of a multipart part, inside a string literal of its language.
fn part_head(part: &Part, escape: impl Fn(&str) -> String) -> String {
    let quote = |text: &str| escape(&format!("\"{}\"", text.replace('"', "%22")));
    let mut head = format!("Content-Disposition: form-data; name={}", quote(&part.name));
    if part.is_file {
        let _ = write!(head, "; filename={}", quote(file_name(part)));
    }
    let file_type = part.is_file.then_some("application/octet-stream");
    if let Some(mime) = part.mime.as_deref().or(file_type) {
        let _ = write!(head, "\\r\\nContent-Type: {}", escape(mime));
    }
    head.push_str("\\r\\n\\r\\n");
    head
}

// ---- Java ----

fn java(request: &Request, notes: &mut Vec<String>) -> String {
    let mut imports = vec![
        "java.net.URI",
        "java.net.http.HttpClient",
        "java.net.http.HttpRequest",
        "java.net.http.HttpResponse",
    ];
    let mut before = String::new();
    let publisher = match &request.body {
        Body::None => "HttpRequest.BodyPublishers.noBody()".to_string(),
        Body::Text(text) => {
            format!("HttpRequest.BodyPublishers.ofString({})", java_string(text))
        }
        Body::File(path) => {
            imports.push("java.nio.file.Path");
            format!(
                "HttpRequest.BodyPublishers.ofFile(Path.of({}))",
                java_string(path)
            )
        }
        Body::Form(parts) => {
            before.push_str("        String boundary = java.util.UUID.randomUUID().toString();\n");
            let mut pieces = Vec::new();
            for part in parts {
                let head = part_head(part, |text| {
                    let quoted = java_string(text);
                    quoted[1..quoted.len() - 1].to_string()
                });
                let text = if part.is_file {
                    String::new()
                } else {
                    let quoted = java_string(&part.value);
                    format!("{}\\r\\n", &quoted[1..quoted.len() - 1])
                };
                pieces.push(format!(
                    "HttpRequest.BodyPublishers.ofString(\"--\" + boundary + \"\\r\\n{head}{text}\")"
                ));
                if part.is_file {
                    imports.push("java.nio.file.Path");
                    let path = java_string(&part.value);
                    pieces.push(format!(
                        "HttpRequest.BodyPublishers.ofFile(Path.of({path}))"
                    ));
                    pieces.push("HttpRequest.BodyPublishers.ofString(\"\\r\\n\")".into());
                }
            }
            pieces.push(
                "HttpRequest.BodyPublishers.ofString(\"--\" + boundary + \"--\\r\\n\")".into(),
            );
            let _ = writeln!(
                before,
                "        HttpRequest.BodyPublisher body = HttpRequest.BodyPublishers.concat(\n                {});",
                pieces.join(",\n                ")
            );
            "body".into()
        }
    };
    let mut calls = String::new();
    if let Some(seconds) = request.timeout {
        imports.push("java.time.Duration");
        let _ = writeln!(
            calls,
            "                .timeout(Duration.ofMillis({}))",
            (seconds * 1000.0).round()
        );
    }
    for (name, value) in headers(request) {
        // The client writes these itself and refuses them from anyone else.
        if ["host", "connection", "expect", "upgrade"].contains(&name.to_lowercase().as_str()) {
            notes.push(notes::refused(name, "HttpClient"));
            continue;
        }
        let (name, value) = (java_string(name), java_string(value));
        let _ = writeln!(calls, "                .header({name}, {value})");
    }
    if matches!(request.body, Body::Form(_)) {
        calls.push_str("                .header(\"Content-Type\", \"multipart/form-data; boundary=\" + boundary)\n");
    }
    if let Some((user, password)) = &request.auth {
        imports.extend(["java.nio.charset.StandardCharsets", "java.util.Base64"]);
        let login = java_string(&format!("{user}:{password}"));
        let _ = writeln!(
            before,
            "        String login = Base64.getEncoder().encodeToString({login}.getBytes(StandardCharsets.UTF_8));"
        );
        calls.push_str("                .header(\"Authorization\", \"Basic \" + login)\n");
    }
    if request.method != "GET" || request.body != Body::None {
        let method = java_string(&request.method);
        let _ = writeln!(calls, "                .method({method}, {publisher})");
    }
    let client = if request.follow {
        "HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build()"
    } else {
        "HttpClient.newHttpClient()"
    };
    let print = if is_head(request) {
        "response.statusCode() + \" \" + response.headers().map()"
    } else {
        "response.body()"
    };
    if request.insecure {
        notes.push(notes::insecure("HttpClient"));
    }
    imports.sort_unstable();
    imports.dedup();
    let imports: String = imports
        .iter()
        .map(|name| format!("import {name};\n"))
        .collect();
    let url = java_string(&strict_url(&request.url));
    format!(
        "{imports}\npublic class Main {{\n    public static void main(String[] args) throws Exception {{\n{before}        HttpRequest request = HttpRequest.newBuilder(URI.create({url}))\n{calls}                .build();\n        HttpClient client = {client};\n        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());\n        System.out.println({print});\n    }}\n}}\n"
    )
}

// ---- C# ----

fn csharp(request: &Request, _: &mut Vec<String>) -> String {
    let mut uses = vec![];
    let mut code = String::new();
    if request.insecure {
        code.push_str("using var handler = new HttpClientHandler\n{\n    ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,\n};\nusing var client = new HttpClient(handler);\n");
    } else {
        code.push_str("using var client = new HttpClient();\n");
    }
    if let Some(seconds) = request.timeout {
        let _ = writeln!(code, "client.Timeout = TimeSpan.FromSeconds({seconds});");
    }
    let method = match request.method.as_str() {
        known @ ("GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS") => {
            format!("HttpMethod.{}{}", &known[..1], known[1..].to_lowercase())
        }
        other => format!("new HttpMethod({})", csharp_string(other)),
    };
    let url = csharp_string(&request.url);
    let _ = writeln!(
        code,
        "using var request = new HttpRequestMessage({method}, {url});"
    );
    let of_content = |name: &str| {
        let name = name.to_ascii_lowercase();
        name.starts_with("content-") || ["allow", "expires", "last-modified"].contains(&&*name)
    };
    for (name, value) in headers(request).filter(|(name, _)| !of_content(name)) {
        let (name, value) = (csharp_string(name), csharp_string(value));
        let _ = writeln!(
            code,
            "request.Headers.TryAddWithoutValidation({name}, {value});"
        );
    }
    if let Some((user, password)) = &request.auth {
        uses.extend(["System.Net.Http.Headers", "System.Text"]);
        let login = csharp_string(&format!("{user}:{password}"));
        let _ = writeln!(
            code,
            "request.Headers.Authorization = new AuthenticationHeaderValue(\n    \"Basic\", Convert.ToBase64String(Encoding.UTF8.GetBytes({login})));"
        );
    }
    let typed = |mime: &str| {
        let mime = csharp_string(mime);
        format!("Headers = {{ ContentType = MediaTypeHeaderValue.Parse({mime}) }}")
    };
    match &request.body {
        Body::None => {}
        Body::Text(text) => {
            let _ = writeln!(
                code,
                "request.Content = new StringContent({});",
                csharp_string(text)
            );
            if header(request, "content-type").is_none() {
                code.push_str("request.Content.Headers.ContentType = null;\n");
            }
        }
        Body::File(path) => {
            let path = csharp_string(path);
            let _ = writeln!(
                code,
                "request.Content = new StreamContent(File.OpenRead({path}));"
            );
        }
        Body::Form(parts) => {
            code.push_str("request.Content = new MultipartFormDataContent\n{\n");
            for part in parts {
                let mut content = if part.is_file {
                    format!(
                        "new StreamContent(File.OpenRead({}))",
                        csharp_string(&part.value)
                    )
                } else {
                    format!("new StringContent({})", csharp_string(&part.value))
                };
                if let Some(mime) = &part.mime {
                    uses.push("System.Net.Http.Headers");
                    let _ = write!(content, " {{ {} }}", typed(mime));
                }
                let name = csharp_string(&part.name);
                let _ = if part.is_file {
                    let file = csharp_string(file_name(part));
                    writeln!(code, "    {{ {content}, {name}, {file} }},")
                } else {
                    writeln!(code, "    {{ {content}, {name} }},")
                };
            }
            code.push_str("};\n");
        }
    }
    if request.body != Body::None {
        // StringContent calls itself text/plain until told otherwise.
        for (name, value) in headers(request).filter(|(name, _)| of_content(name)) {
            let (name, value) = (csharp_string(name), csharp_string(value));
            let _ = writeln!(
                code,
                "request.Content.Headers.Remove({name});\nrequest.Content.Headers.TryAddWithoutValidation({name}, {value});"
            );
        }
    }
    code.push_str("\nusing var response = await client.SendAsync(request);\n");
    code.push_str(if is_head(request) {
        "Console.WriteLine(response);\n"
    } else {
        "Console.WriteLine(await response.Content.ReadAsStringAsync());\n"
    });
    uses.sort_unstable();
    uses.dedup();
    let mut uses: String = uses.iter().map(|name| format!("using {name};\n")).collect();
    if !uses.is_empty() {
        uses.push('\n');
    }
    format!("{uses}{code}")
}

// ---- PHP ----

fn php(request: &Request, notes: &mut Vec<String>) -> String {
    let text = php_string;
    let mut options = String::from("    CURLOPT_RETURNTRANSFER => true,\n");
    let implied = match (&request.body, is_head(request)) {
        (_, true) => "HEAD",
        (Body::Text(_) | Body::Form(_), _) => "POST",
        _ => "GET",
    };
    if is_head(request) {
        options.push_str("    CURLOPT_NOBODY => true,\n    CURLOPT_HEADER => true,\n");
    }
    if request.method != implied {
        let _ = writeln!(
            options,
            "    CURLOPT_CUSTOMREQUEST => {},",
            text(&request.method)
        );
    }
    let mut lines: String = headers(request)
        .map(|(name, value)| {
            // An empty header is written with ; or curl takes it away.
            let line = match value.as_str() {
                "" => format!("{name};"),
                value => format!("{name}: {value}"),
            };
            format!("        {},\n", text(&line))
        })
        .collect();
    if matches!(request.body, Body::Text(_) | Body::File(_))
        && header(request, "content-type").is_none()
    {
        lines.push_str("        'Content-Type:',\n");
    }
    if !lines.is_empty() {
        let _ = writeln!(options, "    CURLOPT_HTTPHEADER => [\n{lines}    ],");
    }
    if let Some((user, password)) = &request.auth {
        let login = text(&format!("{user}:{password}"));
        let _ = writeln!(options, "    CURLOPT_USERPWD => {login},");
    }
    match &request.body {
        Body::None => {}
        Body::Text(body) => {
            let _ = writeln!(options, "    CURLOPT_POSTFIELDS => {},", text(body));
        }
        Body::File(path) => {
            let _ = writeln!(
                options,
                "    CURLOPT_POSTFIELDS => file_get_contents({}),",
                text(path)
            );
        }
        Body::Form(parts) => {
            options.push_str("    CURLOPT_POSTFIELDS => [\n");
            for part in parts {
                let mime = part.mime.as_ref();
                let value = if part.is_file {
                    let mime = mime.map_or("'application/octet-stream'".into(), |mime| text(mime));
                    let (path, file) = (text(&part.value), text(file_name(part)));
                    format!("new CURLFile({path}, {mime}, {file})")
                } else if let Some(mime) = mime {
                    notes.push(notes::part_as_file(&part.name, "PHP"));
                    format!(
                        "new CURLStringFile({}, '', {})",
                        text(&part.value),
                        text(mime)
                    )
                } else {
                    text(&part.value)
                };
                let _ = writeln!(options, "        {} => {value},", text(&part.name));
            }
            options.push_str("    ],\n");
        }
    }
    if request.follow {
        options.push_str("    CURLOPT_FOLLOWLOCATION => true,\n");
    }
    if request.insecure {
        options
            .push_str("    CURLOPT_SSL_VERIFYPEER => false,\n    CURLOPT_SSL_VERIFYHOST => 0,\n");
    }
    if let Some(seconds) = request.timeout {
        let milliseconds = (seconds * 1000.0).round();
        let _ = writeln!(options, "    CURLOPT_TIMEOUT_MS => {milliseconds},");
    }
    format!(
        "<?php\n\n$curl = curl_init({});\ncurl_setopt_array($curl, [\n{options}]);\n$response = curl_exec($curl);\nif ($response === false) {{\n    throw new RuntimeException(curl_error($curl));\n}}\necho $response;\n",
        text(&request.url)
    )
}

// ---- Ruby ----

fn ruby(request: &Request, notes: &mut Vec<String>) -> String {
    let text = ruby_string;
    let mut code = format!(
        "require 'net/http'\n\nuri = URI({})\n",
        text(&strict_url(&request.url))
    );
    let _ = match request.method.as_str() {
        known @ ("GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS") => {
            let name = format!("{}{}", &known[..1], known[1..].to_lowercase());
            writeln!(code, "request = Net::HTTP::{name}.new(uri)")
        }
        other => writeln!(
            code,
            "request = Net::HTTPGenericRequest.new({}, {}, true, uri)",
            text(other),
            request.body != Body::None
        ),
    };
    for (name, value) in headers(request) {
        let _ = writeln!(code, "request[{}] = {}", text(name), text(value));
    }
    if let Some((user, password)) = &request.auth {
        let _ = writeln!(
            code,
            "request.basic_auth({}, {})",
            text(user),
            text(password)
        );
    }
    match &request.body {
        Body::None => {}
        Body::Text(body) => {
            let _ = writeln!(code, "request.body = {}", text(body));
        }
        Body::File(path) => {
            let _ = writeln!(code, "request.body = File.binread({})", text(path));
        }
        Body::Form(parts) => {
            code.push_str("request.set_form(\n  [\n");
            for part in parts {
                let mut options = Vec::new();
                if part.is_file {
                    options.push(format!("filename: {}", text(file_name(part))));
                }
                if let Some(mime) = &part.mime {
                    if part.is_file {
                        options.push(format!("content_type: {}", text(mime)));
                    } else {
                        notes.push(notes::part_type(&part.name, "Net::HTTP"));
                    }
                }
                let options = match options.join(", ") {
                    none if none.is_empty() => none,
                    some => format!(", {{ {some} }}"),
                };
                let value = if part.is_file {
                    format!("File.open({})", text(&part.value))
                } else {
                    text(&part.value)
                };
                let _ = writeln!(code, "    [{}, {value}{options}],", text(&part.name));
            }
            code.push_str("  ],\n  'multipart/form-data'\n)\n");
        }
    }
    let typed = matches!(request.body, Body::None | Body::Form(_))
        || header(request, "content-type").is_some();
    if !typed {
        notes.push(notes::own_type("Net::HTTP"));
    }
    let mut start = String::from("uri.host, uri.port, use_ssl: uri.scheme == 'https'");
    if request.insecure {
        start.push_str(", verify_mode: OpenSSL::SSL::VERIFY_NONE");
    }
    if let Some(seconds) = request.timeout {
        let _ = write!(start, ", read_timeout: {seconds}");
    }
    let _ = writeln!(
        code,
        "\nresponse = Net::HTTP.start({start}) do |http|\n  http.request(request)\nend"
    );
    code.push_str(if is_head(request) {
        "puts response.code, response.to_hash\n"
    } else {
        "puts response.body\n"
    });
    if request.follow {
        notes.push(notes::NO_REDIRECTS.into());
    }
    code
}
