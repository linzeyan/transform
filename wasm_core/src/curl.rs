//! cURL to code: a curl command, read the way a shell and curl read it, as the same request
//! in another language.
mod code;

use std::fmt::Write;

use serde::Serialize;
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct Converted {
    code: String,
    /// What the code does not do that the command does.
    notes: Vec<String>,
}

#[derive(Debug, Default, PartialEq)]
struct Request {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    auth: Option<(String, String)>,
    body: Body,
    insecure: bool,
    follow: bool,
    /// Seconds.
    timeout: Option<f64>,
}

#[derive(Debug, Default, PartialEq)]
enum Body {
    #[default]
    None,
    Text(String),
    /// What the file at this path holds.
    File(String),
    Form(Vec<Part>),
}

#[derive(Debug, PartialEq)]
struct Part {
    name: String,
    /// The text itself, or the path of a file.
    value: String,
    is_file: bool,
    file_name: Option<String>,
    mime: Option<String>,
}

/// What one language cannot do, said on the page.
mod notes {
    pub(super) const GET_BODY: &str =
        "fetch sends no body with GET: this request needs another method or another library";
    pub(super) const NO_REDIRECTS: &str = "Net::HTTP does not follow redirects on its own";

    pub(super) fn insecure(library: &str) -> String {
        format!("{library} always checks the certificate, so -k is not in the code")
    }

    pub(super) fn refused(name: &str, library: &str) -> String {
        format!("{library} writes the {name} header itself and refuses another")
    }

    pub(super) fn own_type(library: &str) -> String {
        format!("{library} adds a Content-Type of its own to this body")
    }

    pub(super) fn part_as_file(name: &str, library: &str) -> String {
        format!("{library} sends the part {name} as a file, to keep its type")
    }

    pub(super) fn part_type(name: &str, library: &str) -> String {
        format!("{library} leaves out the type of the part {name}")
    }
}

/// The request of a curl command in `language`: one of `code::LANGUAGES`.
#[wasm_bindgen]
pub fn convert_curl(command: &str, language: &str) -> Result<JsValue, JsValue> {
    let converted = convert(command, language).map_err(|err| JsValue::from_str(&err))?;
    serde_wasm_bindgen::to_value(&converted).map_err(|err| JsValue::from_str(&err.to_string()))
}

fn convert(command: &str, language: &str) -> Result<Converted, String> {
    let (_, write) = code::LANGUAGES
        .iter()
        .find(|(id, _)| *id == language)
        .ok_or_else(|| format!("unknown language: {language}"))?;
    let (request, mut notes) = read(command)?;
    let code = write(&request, &mut notes);
    Ok(Converted { code, notes })
}

// ---- The shell's part ----

#[derive(Debug, Default)]
struct Words {
    words: Vec<String>,
    /// `$TOKEN` and the like, outside single quotes.
    variables: Vec<String>,
}

const OPEN_QUOTE: &str = "A quote is opened and never closed";

fn split_words(text: &str) -> Result<Words, String> {
    let text = text.replace("\r\n", "\n");
    // Chrome's "Copy as cURL (cmd)": ^ is what \ is elsewhere.
    if text.contains("^\"") || text.contains("^\n") {
        return split_cmd(&text);
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = Words::default();
    let mut word: Option<String> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        i += 1;
        match c {
            ' ' | '\t' | '\n' => out.words.extend(word.take()),
            '\\' => match next {
                Some('\n') => i += 1,
                Some(c) => {
                    word.get_or_insert_default().push(c);
                    i += 1;
                }
                None => {}
            },
            '\'' => {
                let end = position(&chars, i, '\'').ok_or(OPEN_QUOTE)?;
                word.get_or_insert_default().extend(&chars[i..end]);
                i = end + 1;
            }
            '$' if next == Some('\'') => {
                i = ansi_c(&chars, i + 1, word.get_or_insert_default())?;
            }
            '"' => {
                let word = word.get_or_insert_default();
                loop {
                    let c = *chars.get(i).ok_or(OPEN_QUOTE)?;
                    i += 1;
                    match (c, chars.get(i)) {
                        ('"', _) => break,
                        ('\\', Some('\n')) => i += 1,
                        ('\\', Some(&c @ ('"' | '\\' | '$' | '`'))) => {
                            word.push(c);
                            i += 1;
                        }
                        ('$', _) => {
                            out.variables.extend(variable(&chars[i..]));
                            word.push('$');
                        }
                        _ => word.push(c),
                    }
                }
            }
            '#' if word.is_none() => i = position(&chars, i, '\n').unwrap_or(chars.len()),
            // An address pasted without quotes keeps its own &.
            '&' if word.is_some() && next.is_some_and(|c| !c.is_whitespace() && c != '&') => {
                word.get_or_insert_default().push('&');
            }
            '|' | ';' | '&' | '<' | '>' => {
                // The 2 of `2>/dev/null` belongs to the shell too.
                word = word.filter(|word| !(c == '>' && word.parse::<u8>().is_ok()));
                break;
            }
            _ => {
                if c == '$' {
                    out.variables.extend(variable(&chars[i..]));
                }
                word.get_or_insert_default().push(c);
            }
        }
    }
    out.words.extend(word);
    Ok(out)
}

fn position(chars: &[char], from: usize, wanted: char) -> Option<usize> {
    let found = chars[from..].iter().position(|c| *c == wanted)?;
    Some(from + found)
}

/// The name after a `$`, if the shell would put something there.
fn variable(rest: &[char]) -> Option<String> {
    let (open, close) = match rest.first()? {
        '{' => (1, "}"),
        '(' => return Some("$(…)".into()),
        _ => (0, ""),
    };
    let name: String = rest[open..]
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
        .collect();
    let named = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    named.then(|| format!("${}{name}{close}", if open == 1 { "{" } else { "" }))
}

/// `$'…'`, where `\n`, `\x41` and `\u00e9` stand for characters. Returns where it ends.
fn ansi_c(chars: &[char], mut i: usize, word: &mut String) -> Result<usize, String> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 4];
    loop {
        let c = *chars.get(i).ok_or(OPEN_QUOTE)?;
        i += 1;
        if c == '\'' {
            break;
        }
        if c != '\\' {
            bytes.extend(c.encode_utf8(&mut buffer).as_bytes());
            continue;
        }
        let escape = *chars.get(i).ok_or(OPEN_QUOTE)?;
        i += 1;
        let code = |i: &mut usize, radix: u32, longest: usize| {
            let digits: String = chars[*i..]
                .iter()
                .take(longest)
                .take_while(|c| c.is_digit(radix))
                .collect();
            *i += digits.len();
            u32::from_str_radix(&digits, radix).unwrap_or_default()
        };
        match escape {
            'n' => bytes.push(b'\n'),
            't' => bytes.push(b'\t'),
            'r' => bytes.push(b'\r'),
            'a' => bytes.push(7),
            'b' => bytes.push(8),
            'f' => bytes.push(12),
            'v' => bytes.push(11),
            'e' | 'E' => bytes.push(27),
            'x' => bytes.push(code(&mut i, 16, 2) as u8),
            '0'..='7' => {
                i -= 1;
                bytes.push(code(&mut i, 8, 3) as u8);
            }
            'u' | 'U' => {
                let longest = if escape == 'u' { 4 } else { 8 };
                let mut unit = code(&mut i, 16, longest);
                // Chrome writes a character outside the BMP as two halves.
                if (0xd800..0xdc00).contains(&unit) && chars[i..].starts_with(&['\\', 'u']) {
                    i += 2;
                    let low = code(&mut i, 16, 4);
                    unit = 0x10000 + ((unit - 0xd800) << 10) + low.wrapping_sub(0xdc00) % 0x400;
                }
                let c = char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER);
                bytes.extend(c.encode_utf8(&mut buffer).as_bytes());
            }
            other => bytes.extend(other.encode_utf8(&mut buffer).as_bytes()),
        }
    }
    word.push_str(&String::from_utf8_lossy(&bytes));
    Ok(i)
}

/// A Windows command line: `^` escapes a character for cmd, `\` a quote for the program.
fn split_cmd(text: &str) -> Result<Words, String> {
    let mut plain = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            // A line that goes on, or, before an empty one, a line break in the data.
            '^' => match chars.next() {
                Some('\n') => plain.extend(chars.next()),
                other => plain.extend(other),
            },
            c => plain.push(c),
        }
    }
    let mut out = Words::default();
    let mut word: Option<String> = None;
    let mut quoted = false;
    let mut chars = plain.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some('"' | '\\')) => {
                word.get_or_insert_default().extend(chars.next());
            }
            '"' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            ' ' | '\t' | '\n' if !quoted => out.words.extend(word.take()),
            '&' | '|' | '>' if !quoted && word.is_none() => break,
            c => word.get_or_insert_default().push(c),
        }
    }
    if quoted {
        return Err(OPEN_QUOTE.into());
    }
    out.words.extend(word);
    Ok(out)
}

// ---- curl's part ----

const SHORT: &[(char, &str)] = &[
    ('0', "http1.0"),
    ('1', "tlsv1"),
    ('2', "sslv2"),
    ('3', "sslv3"),
    ('4', "ipv4"),
    ('6', "ipv6"),
    ('#', "progress-bar"),
    (':', "next"),
    ('a', "append"),
    ('A', "user-agent"),
    ('b', "cookie"),
    ('B', "use-ascii"),
    ('c', "cookie-jar"),
    ('C', "continue-at"),
    ('d', "data"),
    ('D', "dump-header"),
    ('e', "referer"),
    ('E', "cert"),
    ('f', "fail"),
    ('F', "form"),
    ('g', "globoff"),
    ('G', "get"),
    ('h', "help"),
    ('H', "header"),
    ('i', "include"),
    ('I', "head"),
    ('j', "junk-session-cookies"),
    ('J', "remote-header-name"),
    ('k', "insecure"),
    ('K', "config"),
    ('l', "list-only"),
    ('L', "location"),
    ('m', "max-time"),
    ('M', "manual"),
    ('n', "netrc"),
    ('N', "no-buffer"),
    ('o', "output"),
    ('O', "remote-name"),
    ('p', "proxytunnel"),
    ('P', "ftp-port"),
    ('q', "disable"),
    ('Q', "quote"),
    ('r', "range"),
    ('R', "remote-time"),
    ('s', "silent"),
    ('S', "show-error"),
    ('t', "telnet-option"),
    ('T', "upload-file"),
    ('u', "user"),
    ('U', "proxy-user"),
    ('v', "verbose"),
    ('V', "version"),
    ('w', "write-out"),
    ('x', "proxy"),
    ('X', "request"),
    ('y', "speed-time"),
    ('Y', "speed-limit"),
    ('z', "time-cond"),
    ('Z', "parallel"),
];

/// Long options with a value, from `curl --help all` of 8.20.
#[rustfmt::skip]
const VALUED: &[&str] = &[
    "abstract-unix-socket", "alt-svc", "aws-sigv4", "cacert", "capath", "cert", "cert-type",
    "ciphers", "config", "connect-timeout", "connect-to", "continue-at", "cookie", "cookie-jar",
    "create-file-mode", "crlfile", "curves", "data", "data-ascii", "data-binary", "data-raw",
    "data-urlencode", "delegation", "dns-interface", "dns-ipv4-addr", "dns-ipv6-addr",
    "dns-servers", "doh-url", "dump-header", "ech", "egd-file", "engine", "etag-compare",
    "etag-save", "expect100-timeout", "form", "form-string", "ftp-account",
    "ftp-alternative-to-user", "ftp-method", "ftp-port", "ftp-ssl-ccc-mode",
    "happy-eyeballs-timeout-ms", "haproxy-clientip", "header", "help", "hostpubmd5",
    "hostpubsha256", "hsts", "interface", "ip-tos", "ipfs-gateway", "json", "keepalive-cnt",
    "keepalive-time", "key", "key-type", "knownhosts", "krb", "libcurl", "limit-rate",
    "local-port", "login-options", "mail-auth", "mail-from", "mail-rcpt", "max-filesize",
    "max-redirs", "max-time", "netrc-file", "noproxy", "oauth2-bearer", "output", "output-dir",
    "parallel-max", "parallel-max-host", "pass", "pinnedpubkey", "preproxy", "proto",
    "proto-default", "proto-redir", "proxy", "proxy-cacert", "proxy-capath", "proxy-cert",
    "proxy-cert-type", "proxy-ciphers", "proxy-crlfile", "proxy-header", "proxy-key",
    "proxy-key-type", "proxy-pass", "proxy-pinnedpubkey", "proxy-service-name",
    "proxy-tls13-ciphers", "proxy-tlsauthtype", "proxy-tlspassword", "proxy-tlsuser",
    "proxy-user", "proxy1.0", "pubkey", "quote", "random-file", "range", "rate", "referer",
    "request", "request-target", "resolve", "retry", "retry-delay", "retry-max-time",
    "sasl-authzid", "service-name", "sigalgs", "socks4", "socks4a", "socks5",
    "socks5-gssapi-service", "socks5-hostname", "speed-limit", "speed-time", "stderr",
    "telnet-option", "tftp-blksize", "time-cond", "tls-max", "tls13-ciphers", "tlsauthtype",
    "tlspassword", "tlsuser", "trace", "trace-ascii", "trace-config", "unix-socket",
    "upload-file", "upload-flags", "url", "url-query", "user", "user-agent", "variable",
    "vlan-priority", "write-out",
];

/// About what curl prints or how it connects, which leaves the request itself alone.
#[rustfmt::skip]
const QUIET: &[&str] = &[
    "basic", "compressed", "cookie-jar", "create-dirs", "disable", "dump-header", "fail",
    "fail-early", "fail-with-body", "globoff", "http1.0", "http1.1", "http2",
    "http2-prior-knowledge", "http3", "http3-only", "include", "ipv4", "ipv6",
    "junk-session-cookies", "keepalive-time", "list-only", "max-redirs", "no-alpn", "no-buffer",
    "no-clobber", "no-keepalive", "no-progress-meter", "no-sessionid", "output", "output-dir",
    "parallel", "parallel-immediate", "parallel-max", "path-as-is", "progress-bar", "rate",
    "remote-header-name", "remote-name", "remote-name-all", "remote-time", "remove-on-error",
    "retry", "retry-all-errors", "retry-connrefused", "retry-delay", "retry-max-time",
    "show-error", "silent", "speed-limit", "speed-time", "ssl", "ssl-no-revoke", "ssl-reqd",
    "stderr", "styled-output", "tcp-fastopen", "tcp-nodelay", "tls-max", "tlsv1", "tlsv1.0",
    "tlsv1.1", "tlsv1.2", "tlsv1.3", "trace", "trace-ascii", "trace-ids", "trace-time",
    "verbose", "write-out", "xattr",
];

#[derive(Default)]
struct Command {
    request: Request,
    method: Option<String>,
    urls: Vec<String>,
    /// Headers that options stand for: one given by its name wins.
    implied: Vec<(&'static str, String)>,
    /// `Name:` takes a header away that curl would send on its own.
    removed: Vec<String>,
    data: Vec<String>,
    data_file: Option<String>,
    parts: Vec<Part>,
    upload: Option<String>,
    query: Vec<String>,
    json: bool,
    get: bool,
    head: bool,
    left_out: Vec<String>,
}

fn read(text: &str) -> Result<(Request, Vec<String>), String> {
    let Words { words, variables } = split_words(text)?;
    let is_curl = |word: &str| {
        let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
        name == "curl" || name == "curl.exe"
    };
    let start = words
        .iter()
        .position(|word| is_curl(word))
        .filter(|start| {
            words[..*start].iter().all(|word| {
                matches!(word.as_str(), "$" | "%" | "#" | "sudo" | "time") || word.contains('=')
            })
        })
        .ok_or("Paste a command that starts with curl")?;
    let mut notes = Vec::new();
    let mut words = words.into_iter().skip(start + 1).peekable();
    let mut command = Command::default();
    while let Some(word) = words.next() {
        if word == "--next" || word == "-:" || is_curl(&word) {
            notes.push("Only the first request is here".to_string());
            break;
        }
        if let Some(name) = word.strip_prefix("--") {
            let value = if VALUED.contains(&name) {
                let missing = || format!("{word} needs a value after it");
                Some(words.next().ok_or_else(missing)?)
            } else {
                None
            };
            command.option(name, value, &word)?;
        } else if word.len() > 1 && word.starts_with('-') {
            // `-sSL`, and `-XPOST` with its value attached.
            let mut rest = &word[1..];
            while let Some(letter) = rest.chars().next() {
                rest = &rest[letter.len_utf8()..];
                let written = format!("-{letter}");
                let name = SHORT
                    .iter()
                    .find(|(short, _)| *short == letter)
                    .map_or(written.as_str(), |(_, name)| *name);
                if VALUED.contains(&name) {
                    let value = if rest.is_empty() {
                        words
                            .next()
                            .ok_or_else(|| format!("{written} needs a value after it"))?
                    } else {
                        rest.to_string()
                    };
                    command.option(name, Some(value), &written)?;
                    break;
                }
                command.option(name, None, &written)?;
            }
        } else {
            command.urls.push(word);
        }
    }
    let request = command.finish(&mut notes)?;
    let mut named: Vec<&String> = Vec::new();
    for variable in &variables {
        if !named.contains(&variable) {
            named.push(variable);
            notes.push(format!(
                "{variable} is copied as it is: the shell would have filled it in"
            ));
        }
    }
    Ok((request, notes))
}

impl Command {
    fn option(&mut self, name: &str, value: Option<String>, written: &str) -> Result<(), String> {
        let value = value.unwrap_or_default();
        match name {
            "url" => self.urls.push(value),
            "request" => self.method = Some(value),
            "get" => self.get = true,
            "head" => self.head = true,
            "insecure" => self.request.insecure = true,
            "location" | "location-trusted" => self.request.follow = true,
            "max-time" => match value.parse() {
                Ok(seconds) => self.request.timeout = Some(seconds),
                Err(_) => return Err(format!("{value} is not a number of seconds")),
            },
            "header" => self.header(&value),
            "user-agent" => self.imply("User-Agent", value),
            "referer" => {
                let address = value.trim_end_matches(";auto");
                self.imply("Referer", address.to_string());
            }
            "cookie" if value.contains('=') => {
                let known = self.implied.iter().find(|(name, _)| *name == "Cookie");
                let value = known.map_or(value.clone(), |(_, known)| format!("{known}; {value}"));
                self.imply("Cookie", value);
            }
            "oauth2-bearer" => self.imply("Authorization", format!("Bearer {value}")),
            "range" => self.imply("Range", format!("bytes={value}")),
            "user" => {
                let (user, password) = value.split_once(':').unwrap_or((&value, ""));
                self.request.auth = Some((user.to_string(), password.to_string()));
            }
            "data" | "data-ascii" | "data-binary" | "json" => {
                self.json |= name == "json";
                match value.strip_prefix('@') {
                    Some(path) => self.data_file = Some(path.to_string()),
                    // Each --json goes on where the last one stopped; the others get an & between.
                    None if name == "json" && !self.data.is_empty() => {
                        let last = self.data.len() - 1;
                        self.data[last].push_str(&value);
                    }
                    None => self.data.push(value),
                }
            }
            "data-raw" => self.data.push(value),
            "data-urlencode" => match url_encoded(&value) {
                Some(text) => self.data.push(text),
                None => self.left_out.push(format!("{written} {value}")),
            },
            "url-query" => match value.strip_prefix('+') {
                Some(raw) => self.query.push(raw.to_string()),
                None => match url_encoded(&value) {
                    Some(text) => self.query.push(text),
                    None => self.left_out.push(format!("{written} {value}")),
                },
            },
            "form" => match form_part(&value) {
                Some(part) => self.parts.push(part),
                None => self.left_out.push(format!("{written} {value}")),
            },
            "form-string" => {
                let (name, text) = value.split_once('=').unwrap_or((&value, ""));
                self.parts.push(Part {
                    name: name.to_string(),
                    value: text.to_string(),
                    is_file: false,
                    file_name: None,
                    mime: None,
                });
            }
            "upload-file" => self.upload = Some(value),
            _ if QUIET.contains(&name) => {}
            _ => self.left_out.push(written.to_string()),
        }
        Ok(())
    }

    fn header(&mut self, line: &str) {
        if line.starts_with('@') {
            self.left_out.push(format!("-H {line}"));
        } else if let Some((name, value)) =
            line.split_once(':').filter(|(name, _)| !name.is_empty())
        {
            let (name, value) = (name.trim(), value.trim());
            if value.is_empty() {
                self.removed.push(name.to_ascii_lowercase());
            } else if !name.eq_ignore_ascii_case("content-length") {
                self.add_header(name, value);
            }
        } else if let Some(name) = line.strip_suffix(';') {
            self.add_header(name, "");
        }
    }

    fn position(&self, name: &str) -> Option<usize> {
        let mut headers = self.request.headers.iter();
        headers.position(|(other, _)| other.eq_ignore_ascii_case(name))
    }

    /// A name that comes twice becomes one line, which means the same.
    fn add_header(&mut self, name: &str, value: &str) {
        match self.position(name) {
            Some(index) => {
                let between = if name.eq_ignore_ascii_case("cookie") {
                    "; "
                } else {
                    ", "
                };
                let known = &mut self.request.headers[index].1;
                known.push_str(between);
                known.push_str(value);
            }
            None => self
                .request
                .headers
                .push((name.to_string(), value.to_string())),
        }
    }

    /// The last option of a kind is the one that counts.
    fn imply(&mut self, name: &'static str, value: String) {
        self.implied.retain(|(other, _)| *other != name);
        self.implied.push((name, value));
    }

    fn finish(mut self, notes: &mut Vec<String>) -> Result<Request, String> {
        if self.urls.is_empty() {
            return Err("This command has no address".into());
        }
        if self.urls.len() > 1 {
            notes.push("Only the first address is here".into());
        }
        let mut url = self.urls.swap_remove(0);
        let mut implied = "GET";
        if let Some(path) = self.upload.take() {
            implied = "PUT";
            if url.ends_with('/') {
                url.push_str(path.rsplit('/').next().unwrap_or(&path));
            }
            self.request.body = Body::File(path);
        } else if !self.parts.is_empty() {
            implied = "POST";
            self.request.body = Body::Form(std::mem::take(&mut self.parts));
        } else if self.get || self.head {
            self.query.append(&mut self.data);
        } else if self.data_file.is_some() || !self.data.is_empty() {
            implied = "POST";
            if self.json {
                self.imply("Content-Type", "application/json".into());
                self.imply("Accept", "application/json".into());
            } else {
                self.imply("Content-Type", "application/x-www-form-urlencoded".into());
            }
            self.request.body = match self.data_file.take() {
                Some(path) if self.data.is_empty() => Body::File(path),
                Some(path) => {
                    self.left_out.push(format!("-d @{path}"));
                    Body::Text(self.data.join("&"))
                }
                None => Body::Text(self.data.join("&")),
            };
        }
        if self.head {
            implied = "HEAD";
        }
        self.request.method = self.method.take().unwrap_or_else(|| implied.into());
        if let Some(index) = self.position("accept-encoding") {
            self.request.headers.remove(index);
            notes.push(
                "Accept-Encoding is left to the library, which unpacks the answer too".into(),
            );
        }
        let (url, auth) = address(&url, &self.query);
        self.request.url = url;
        self.request.auth = self.request.auth.or(auth);
        for (name, value) in std::mem::take(&mut self.implied) {
            let known = self.position(name).is_some();
            if !known && !self.removed.contains(&name.to_ascii_lowercase()) {
                self.request.headers.push((name.to_string(), value));
            }
        }
        if self.position("authorization").is_some() {
            self.request.auth = None;
        }
        if !self.left_out.is_empty() {
            let options = self.left_out.join(", ");
            notes.push(format!("Not in the code: {options}"));
        }
        Ok(self.request)
    }
}

/// `-F name=text`, `name=@path` with `;type=` and `;filename=` after either. As in curl, a
/// value with a `;` in it needs quotes, and what follows the `;` is dropped without them.
fn form_part(text: &str) -> Option<Part> {
    let (name, mut rest) = text.split_once('=')?;
    let is_file = rest.starts_with('@');
    if is_file {
        rest = &rest[1..];
    }
    // `<path` is the text of a file as a plain field.
    if rest.starts_with('<') || (is_file && rest == "-") {
        return None;
    }
    let value = form_word(&mut rest);
    let (mut file_name, mut mime) = (None, None::<String>);
    let mut in_type = false;
    while !rest.is_empty() {
        rest = rest.trim_start();
        let known = ["filename=", "type=", "headers=", "encoder="]
            .into_iter()
            .find(|known| rest.starts_with(known));
        rest = &rest[known.map_or(0, str::len)..];
        let word = form_word(&mut rest);
        match known {
            Some("filename=") => file_name = Some(word),
            Some("type=") => mime = Some(word),
            // `type=text/plain;charset=utf-8`
            None if in_type => mime = mime.map(|mime| format!("{mime};{word}")),
            _ => {}
        }
        in_type = known == Some("type=") || (known.is_none() && in_type);
    }
    Some(Part {
        name: name.to_string(),
        value,
        is_file,
        file_name,
        mime,
    })
}

/// What comes before the next `;`, which it takes too; `"` around it keeps a `;` inside.
fn form_word(rest: &mut &str) -> String {
    let mut word = String::new();
    let mut chars = rest.char_indices().peekable();
    let quoted = rest.starts_with('"');
    if quoted {
        chars.next();
        while let Some((_, c)) = chars.next() {
            match (c, chars.peek()) {
                ('"', _) => break,
                ('\\', Some(&(_, c @ ('"' | '\\')))) => {
                    word.push(c);
                    chars.next();
                }
                _ => word.push(c),
            }
        }
    }
    let end = chars.find(|(_, c)| *c == ';').map(|(at, _)| at);
    if !quoted {
        word = rest[..end.unwrap_or(rest.len())].to_string();
    }
    *rest = end.map_or("", |at| &rest[at + 1..]);
    word
}

/// `--data-urlencode`: `text`, `=text` or `name=text`; `name@file` is left to the caller.
fn url_encoded(text: &str) -> Option<String> {
    let encode = |text: &str| urlencoding::encode(text).replace("%20", "+");
    match text.find(['=', '@']) {
        Some(at) if text[at..].starts_with('@') => None,
        Some(0) => Some(encode(&text[1..])),
        Some(at) => Some(format!("{}={}", &text[..at], encode(&text[at + 1..]))),
        None => Some(encode(text)),
    }
}

/// Percent-encodes only what an address may not hold as it is.
fn safe(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&byte) {
            out.push(byte.into());
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The address with a scheme and its query, and the name and password it held.
fn address(url: &str, query: &[String]) -> (String, Option<(String, String)>) {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(end);
    let (login, host) = match host.rsplit_once('@') {
        Some((login, host)) => (Some(login), host),
        None => (None, host),
    };
    let path = path.split('#').next().unwrap_or(path);
    let mut url = format!("{scheme}://{host}{}", safe(path));
    for piece in query {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&safe(piece));
    }
    let auth = login.map(|login| {
        let decode = |text: &str| match urlencoding::decode(text) {
            Ok(text) => text.into_owned(),
            Err(_) => text.to_string(),
        };
        let (user, password) = login.split_once(':').unwrap_or((login, ""));
        (decode(user), decode(password))
    });
    (url, auth)
}

#[cfg(test)]
#[path = "curl/tests.rs"]
mod tests;
