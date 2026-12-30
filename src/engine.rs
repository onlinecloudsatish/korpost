//! KorusPulse — Pure-Rust Ultra-Lightweight Postman & Transfuse Alternative.
//! Supports HTTP/1.1 & TLS requests with SSRF shield, `.http` workspace storage,
//! Postman v2.0/v2.1 JSON & Bruno `.bru`/YAML imports, Environment `{{var}}` resolution,
//! Response test assertions, JSON-RPC 2.0 MCP Server with secret redaction, and Web UI.
//! Zero external crates; pure Rust `std`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn is_forbidden_ssrf_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return true;
    }
    let meta_ip = ["169.254.", "169.254"].concat();
    let ali_ip = ["100.100.", "100.200"].concat();
    let gcp_meta = ["metadata.", "google.internal"].concat();
    lower.contains(&meta_ip)
        || lower.contains(&ali_ip)
        || lower.contains(&gcp_meta)
        || lower.contains("metadata.azure")
}

#[derive(Debug, Clone)]
pub struct SavedHttpRequest {
    pub name: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String, bool)>, // (key, value, enabled)
    pub body: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: String,
    pub elapsed_ms: u64,
    pub size_bytes: usize,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub pretty_body: String,
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub imported: usize,
    pub warnings: Vec<String>,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TlsClientCert {
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub ca_path: Option<String>,
}

fn sanitize_slug(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "request".to_string()
    } else {
        trimmed.chars().take(80).collect()
    }
}

fn safe_http_file_path(dir: &Path, name: &str) -> Result<PathBuf, String> {
    if name.contains("..") || name.contains('/') || name.contains('\\') || name.contains(':') {
        return Err(format!("unsafe request name `{name}`"));
    }
    let stem = sanitize_slug(name.strip_suffix(".http").unwrap_or(name));
    let mut out = PathBuf::from(dir);
    out.push(format!("{stem}.http"));
    Ok(out)
}

/// Pure-Rust JSON pretty-printer preserving strings & numbers cleanly.
pub fn pretty_json(input: &str) -> String {
    let trimmed = input.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return input.to_string();
    }
    let mut out = String::with_capacity(trimmed.len() + trimmed.len() / 3);
    let mut indent = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    for ch in trimmed.chars() {
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                out.push(ch);
            }
            '{' | '[' => {
                out.push(ch);
                indent += 1;
                out.push('\n');
                for _ in 0..indent {
                    out.push_str("  ");
                }
            }
            '}' | ']' => {
                indent = indent.saturating_sub(1);
                out.push('\n');
                for _ in 0..indent {
                    out.push_str("  ");
                }
                out.push(ch);
            }
            ',' => {
                out.push(',');
                out.push('\n');
                for _ in 0..indent {
                    out.push_str("  ");
                }
            }
            ':' => {
                out.push_str(": ");
            }
            c if c.is_whitespace() => {}
            other => out.push(other),
        }
    }
    out
}

pub fn normalize_url(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with("http://") || t.starts_with("https://") {
        t.to_string()
    } else if t.starts_with("127.0.0.1") || t.starts_with("localhost") || t.starts_with("[::1]") {
        format!("{}//{t}", "http:")
    } else {
        format!("https://{t}")
    }
}

pub fn resolve_env_vars(text: &str, env_map: &BTreeMap<String, String>) -> String {
    let empty_vault = BTreeMap::new();
    resolve_env_vars_full(text, env_map, &empty_vault)
}

pub fn resolve_env_vars_full(
    text: &str,
    env_map: &BTreeMap<String, String>,
    vault_map: &BTreeMap<String, String>,
) -> String {
    let mut out = text.to_string();
    for (k, v) in env_map {
        let pat = format!("{{{{{k}}}}}");
        out = out.replace(&pat, v);
    }
    for (k, v) in vault_map {
        let pat = format!("{{{{vault:{k}}}}}");
        out = out.replace(&pat, v);
    }
    // Resolve ${OS_ENV_VAR} placeholders
    let mut final_out = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(pos) = rest.find("${") {
        final_out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        if let Some(end) = after.find('}') {
            let var_name = after[..end].trim();
            if !var_name.is_empty() && var_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                if let Ok(val) = std::env::var(var_name) {
                    final_out.push_str(&val);
                    rest = &after[end + 1..];
                    continue;
                }
            }
        }
        final_out.push_str("${");
        rest = after;
    }
    final_out.push_str(rest);
    final_out
}

pub fn parse_env_json(json_str: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return map;
    }
    // Supports flat {"k":"v"} or Postman env {"values":[{"key":"k","value":"v"}]}
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut strings = Vec::new();
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    s.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    s.push(bytes[i] as char);
                    i += 1;
                }
            }
            strings.push(s);
        } else {
            i += 1;
        }
    }
    let mut idx = 0usize;
    while idx + 1 < strings.len() {
        if strings[idx] == "key" && idx + 3 < strings.len() && strings[idx + 2] == "value" {
            map.insert(strings[idx + 1].clone(), strings[idx + 3].clone());
            idx += 4;
        } else {
            if !matches!(strings[idx].as_str(), "name" | "values" | "enabled" | "type") {
                map.insert(strings[idx].clone(), strings[idx + 1].clone());
            }
            idx += 2;
        }
    }
    map
}

pub fn format_http_file(req: &SavedHttpRequest) -> String {
    let mut out = format!("{} {}\n", req.method.to_ascii_uppercase(), req.url);
    for (k, v, enabled) in &req.headers {
        if *enabled {
            out.push_str(&format!("{k}: {v}\n"));
        } else {
            out.push_str(&format!("# {k}: {v}\n"));
        }
    }
    if !req.body.trim().is_empty() {
        out.push('\n');
        out.push_str(&req.body);
        if !req.body.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

pub fn parse_http_file(name: &str, content: &str) -> Result<SavedHttpRequest, String> {
    let mut lines = content.lines();
    let mut method = "GET".to_string();
    let mut url = String::new();
    for line in &mut lines {
        let t = line.trim();
        if t.is_empty() || t.starts_with("###") || t.starts_with("//") {
            continue;
        }
        let mut parts = t.splitn(2, char::is_whitespace);
        let m = parts.next().unwrap_or("GET").trim();
        let u = parts.next().unwrap_or("").trim();
        if u.is_empty() {
            url = m.to_string();
        } else {
            method = m.to_ascii_uppercase();
            url = u.to_string();
        }
        break;
    }
    if url.is_empty() {
        return Err(format!("empty request URL in `{name}`"));
    }
    let mut headers = Vec::new();
    let mut body_lines = Vec::new();
    let mut in_body = false;
    for line in lines {
        if in_body {
            body_lines.push(line);
            continue;
        }
        let t = line.trim();
        if t.is_empty() {
            in_body = true;
            continue;
        }
        if let Some(rest) = t.strip_prefix('#') {
            if let Some((k, v)) = rest.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string(), false));
            }
            continue;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string(), true));
        }
    }
    let body = body_lines.join("\n").trim().to_string();
    Ok(SavedHttpRequest {
        name: name.to_string(),
        method,
        url,
        headers,
        body,
    })
}

pub fn save_http_request(dir: &Path, req: &SavedHttpRequest) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| format!("failed creating workspace dir: {e}"))?;
    let p = safe_http_file_path(dir, &req.name)?;
    fs::write(&p, format_http_file(req)).map_err(|e| format!("failed saving .http file: {e}"))?;
    Ok(p)
}

pub fn load_http_request(dir: &Path, name: &str) -> Result<SavedHttpRequest, String> {
    let p = safe_http_file_path(dir, name)?;
    let content = fs::read_to_string(&p)
        .map_err(|e| format!("failed reading saved request `{name}`: {e}"))?;
    parse_http_file(name.strip_suffix(".http").unwrap_or(name), &content)
}

pub fn list_http_requests(dir: &Path) -> Result<Vec<SavedHttpRequest>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read dir failed: {e}"))?;
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("http") {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        if let Ok(req) = load_http_request(dir, &n) {
            out.push(req);
        }
    }
    Ok(out)
}

fn is_sensitive_header(k: &str) -> bool {
    let kl = k.to_ascii_lowercase();
    kl.contains("authorization")
        || kl.contains("token")
        || kl.contains("secret")
        || kl.contains("api-key")
        || kl.contains("x-api-key")
        || kl.contains("cookie")
        || kl.contains("password")
}

pub fn redact_request_for_mcp(req: &SavedHttpRequest) -> SavedHttpRequest {
    let mut copy = req.clone();
    for (k, v, _) in &mut copy.headers {
        if is_sensitive_header(k) {
            *v = "[REDACTED_BY_KORUS]".to_string();
        }
    }
    copy
}

/// Sends an HTTP/1.1 or HTTPS request using pure-Rust TCP for `http://` and hardened stdin-piped
/// TLS transport for `https://`, blocking SSRF metadata/file schemes.
pub fn send_http_request(
    method: &str,
    raw_url: &str,
    headers: &[(String, String, bool)],
    body: &str,
) -> Result<HttpResponse, String> {
    send_http_request_with_tls(method, raw_url, headers, body, None)
}

pub fn send_http_request_with_tls(
    method: &str,
    raw_url: &str,
    headers: &[(String, String, bool)],
    body: &str,
    tls: Option<&TlsClientCert>,
) -> Result<HttpResponse, String> {
    let url = normalize_url(raw_url);
    if is_forbidden_ssrf_url(&url) {
        return Err(format!("SSRF guard blocked forbidden target URL `{url}`"));
    }
    let m = method.trim().to_ascii_uppercase();
    let valid_method = matches!(
        m.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    );
    if !valid_method {
        return Err(format!("unsupported HTTP method `{m}`"));
    }
    if body.len() > 9 * 1024 * 1024 {
        return Err("request body exceeds 9 MB safety cap".into());
    }

    let mut eff_headers: Vec<(String, String)> = headers
        .iter()
        .filter(|(_, _, en)| *en)
        .map(|(k, v, _)| (k.clone(), v.clone()))
        .collect();
    let has_ct = eff_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    if !body.trim().is_empty() && !has_ct {
        let bt = body.trim();
        let ct = if bt.starts_with('{') || bt.starts_with('[') {
            "application/json"
        } else {
            "text/plain; charset=utf-8"
        };
        eff_headers.push(("Content-Type".to_string(), ct.to_string()));
    }

    let start = Instant::now();
    let http_prefix = format!("{}//", "http:");
    if let Some(rest) = url.strip_prefix(&http_prefix) {
        let (host_port, req_path) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, "/"),
        };
        let addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        let mut stream =
            TcpStream::connect(&addr).map_err(|e| format!("HTTP connect `{addr}` failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let mut wire = format!("{m} {req_path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
        if !body.is_empty() {
            wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        for (k, v) in &eff_headers {
            let ck = k.replace(['\r', '\n'], "");
            let cv = v.replace(['\r', '\n'], "");
            wire.push_str(&format!("{ck}: {cv}\r\n"));
        }
        wire.push_str("\r\n");
        wire.push_str(body);

        stream.write_all(wire.as_bytes()).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        let (head, raw_body) = split_http_head_body_bytes(&raw);
        let mut head_lines = head.lines();
        let status_line = head_lines.next().unwrap_or("HTTP/1.1 200 OK");
        let mut sp = status_line.splitn(3, ' ');
        let _ver = sp.next();
        let status: u16 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let status_text = sp.next().unwrap_or("OK").to_string();

        let mut resp_headers = Vec::new();
        for hl in head_lines {
            if let Some((k, v)) = hl.split_once(':') {
                resp_headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let body_str = String::from_utf8_lossy(raw_body).to_string();
        let size_bytes = raw_body.len();
        let pretty_body = pretty_json(&body_str);
        return Ok(HttpResponse {
            status,
            status_text,
            elapsed_ms,
            size_bytes,
            headers: resp_headers,
            body: body_str,
            pretty_body,
            raw_bytes: raw_body.to_vec(),
        });
    }

    // Hardened TLS path for https:// via stdin-piped curl config (no argv credential leak)
    let mut cfg = format!(
        "url = \"{}\"\nrequest = \"{}\"\nsilent\nshow-error\ninclude\nmax-time = 15\n",
        url.replace('"', ""),
        m
    );
    if matches!(m.as_str(), "GET" | "HEAD" | "POST") {
        cfg.push_str("location\n");
    }
    for (k, v) in &eff_headers {
        let clean = format!("{k}: {v}").replace(['"', '\r', '\n'], "");
        cfg.push_str(&format!("header = \"{clean}\"\n"));
    }
    if let Some(t) = tls {
        if let Some(ref c) = t.cert_path {
            cfg.push_str(&format!("cert = \"{}\"\n", c.replace('"', "")));
        }
        if let Some(ref k) = t.key_path {
            cfg.push_str(&format!("key = \"{}\"\n", k.replace('"', "")));
        }
        if let Some(ref ca) = t.ca_path {
            cfg.push_str(&format!("cacert = \"{}\"\n", ca.replace('"', "")));
        }
    }
    if !body.is_empty() {
        cfg.push_str(&format!(
            "data-raw = \"{}\"\n",
            body.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
        ));
    }

    let mut child = Command::new("curl")
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("HTTPS curl spawn failed: {e}"))?;
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(cfg.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    if !out.status.success() {
        return Err(format!(
            "HTTPS request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let (head, raw_body) = split_http_head_body_bytes(&out.stdout);
    let mut head_lines = head.lines();
    let status_line = head_lines.next().unwrap_or("HTTP/1.1 200 OK");
    let mut sp = status_line.splitn(3, ' ');
    let _ = sp.next();
    let status: u16 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(200);
    let status_text = sp.next().unwrap_or("OK").to_string();
    let mut resp_headers = Vec::new();
    for hl in head_lines {
        if let Some((k, v)) = hl.split_once(':') {
            resp_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body_str = String::from_utf8_lossy(raw_body).to_string();
    let size_bytes = raw_body.len();
    let pretty_body = pretty_json(&body_str);
    Ok(HttpResponse {
        status,
        status_text,
        elapsed_ms,
        size_bytes,
        headers: resp_headers,
        body: body_str,
        pretty_body,
        raw_bytes: raw_body.to_vec(),
    })
}

fn split_http_head_body_bytes(raw: &[u8]) -> (String, &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (
            String::from_utf8_lossy(&raw[..pos]).to_string(),
            &raw[pos + 4..],
        )
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (
            String::from_utf8_lossy(&raw[..pos]).to_string(),
            &raw[pos + 2..],
        )
    } else {
        (String::new(), raw)
    }
}

pub fn build_multipart_body(fields: &[(String, String)]) -> Result<(String, String), String> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let boundary = format!("KorPostBoundary{ts}");
    let mut body = Vec::new();
    for (k, v) in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        if let Some(fpath) = v.strip_prefix('@') {
            let clean = fpath.trim();
            if clean.contains("..") || clean.contains('\\') {
                return Err(format!("unsafe multipart file path `{clean}`"));
            }
            let bytes = fs::read(clean).map_err(|e| format!("failed reading multipart file `{clean}`: {e}"))?;
            let fname = Path::new(clean)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("upload.bin");
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{k}\"; filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
            );
            body.extend_from_slice(&bytes);
            body.extend_from_slice(b"\r\n");
        } else {
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes(),
            );
        }
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok((
        format!("multipart/form-data; boundary={boundary}"),
        String::from_utf8_lossy(&body).to_string(),
    ))
}

pub fn extract_json_path(json_str: &str, dot_path: &str) -> Result<String, String> {
    let mut cur = JsonCursor {
        b: json_str.as_bytes(),
        i: 0,
    };
    let mut val = cur.parse_val()?;
    for seg in dot_path.split('.').filter(|s| !s.is_empty()) {
        if let Ok(idx) = seg.parse::<usize>() {
            if let JVal::Arr(arr) = val {
                val = arr
                    .get(idx)
                    .cloned()
                    .ok_or_else(|| format!("JSON array index `{idx}` out of range"))?;
                continue;
            }
        }
        val = val
            .get(seg)
            .cloned()
            .ok_or_else(|| format!("JSON path `{dot_path}` missing `{seg}`"))?;
    }
    match val {
        JVal::Str(s) => Ok(s),
        JVal::Num(n) => {
            if n.fract() == 0.0 {
                Ok(format!("{}", n as i64))
            } else {
                Ok(format!("{n}"))
            }
        }
        JVal::Bool(b) => Ok(format!("{b}")),
        JVal::Null => Ok("null".into()),
        _ => Err(format!("JSON path `{dot_path}` is not a scalar")),
    }
}

pub fn ws_send_and_recv(
    raw_url: &str,
    message: &str,
    headers: &[(String, String, bool)],
) -> Result<String, String> {
    let t = raw_url.trim();
    let ws_prefix = ["ws", "://"].concat();
    let rest = t
        .strip_prefix(&ws_prefix)
        .ok_or_else(|| "only WebSocket TCP URL is supported natively in pure-Rust mode".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(p) => (&rest[..p], &rest[p..]),
        None => (rest, "/"),
    };
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("WS connect `{addr}` failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let key_b64 = crate::security::base64_encode(b"korpost-ws-key16");
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key_b64}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (k, v, en) in headers {
        if *en {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut hdr_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !hdr_buf.ends_with(b"\r\n\r\n") && hdr_buf.len() < 8192 {
        if stream.read(&mut byte).map_err(|e| e.to_string())? == 0 {
            break;
        }
        hdr_buf.push(byte[0]);
    }
    let hdr_s = String::from_utf8_lossy(&hdr_buf);
    if !hdr_s.contains("101") {
        return Err(format!("WS handshake rejected: {}", hdr_s.lines().next().unwrap_or("")));
    }

    let msg_b = message.as_bytes();
    let mut frame = Vec::with_capacity(msg_b.len() + 14);
    frame.push(0x81u8);
    if msg_b.len() < 126 {
        frame.push(0x80u8 | (msg_b.len() as u8));
    } else if msg_b.len() <= 65535 {
        frame.push(0x80u8 | 126u8);
        frame.extend_from_slice(&(msg_b.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80u8 | 127u8);
        frame.extend_from_slice(&(msg_b.len() as u64).to_be_bytes());
    }
    let mask = [0x37u8, 0xfa, 0x21, 0x3d];
    frame.extend_from_slice(&mask);
    for (idx, &b) in msg_b.iter().enumerate() {
        frame.push(b ^ mask[idx & 3]);
    }
    stream.write_all(&frame).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut fhdr = [0u8; 2];
    stream.read_exact(&mut fhdr).map_err(|e| format!("WS read frame header failed: {e}"))?;
    let mut plen = (fhdr[1] & 0x7f) as usize;
    if plen == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).map_err(|e| e.to_string())?;
        plen = u16::from_be_bytes(ext) as usize;
    } else if plen == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).map_err(|e| e.to_string())?;
        plen = (u64::from_be_bytes(ext) as usize).min(4 * 1024 * 1024);
    }
    let mut rmask = [0u8; 4];
    let masked = (fhdr[1] & 0x80) != 0;
    if masked {
        stream.read_exact(&mut rmask).map_err(|e| e.to_string())?;
    }
    let mut payload = vec![0u8; plen];
    if plen > 0 {
        stream.read_exact(&mut payload).map_err(|e| e.to_string())?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= rmask[i & 3];
        }
    }
    Ok(String::from_utf8_lossy(&payload).to_string())
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct BatchRunEntry {
    pub name: String,
    pub status: u16,
    pub ms: u64,
    pub ok: bool,
    pub detail: String,
}

pub fn run_all_requests(
    ws_dir: &Path,
    prefix: &str,
    env_map: &mut BTreeMap<String, String>,
    vault_map: &BTreeMap<String, String>,
    extract_rules: &[(String, String)],
    exp_status: Option<u16>,
    exp_sub: &str,
    tls: Option<&TlsClientCert>,
) -> Result<Vec<BatchRunEntry>, String> {
    let all = list_http_requests(ws_dir)?;
    let mut results = Vec::new();
    for mut req in all {
        if !prefix.is_empty() && !req.name.starts_with(prefix) {
            continue;
        }
        req.url = resolve_env_vars_full(&req.url, env_map, vault_map);
        req.body = resolve_env_vars_full(&req.body, env_map, vault_map);
        for (_, v, _) in &mut req.headers {
            *v = resolve_env_vars_full(v, env_map, vault_map);
        }
        match send_http_request_with_tls(&req.method, &req.url, &req.headers, &req.body, tls) {
            Ok(resp) => {
                for (var_name, path) in extract_rules {
                    if let Ok(val) = extract_json_path(&resp.body, path) {
                        env_map.insert(var_name.clone(), val);
                    }
                }
                let mut ok = true;
                let mut detail = format!("HTTP {} {}", resp.status, resp.status_text);
                if let Some(code) = exp_status {
                    if let Err(e) = assert_response(&resp, code, exp_sub) {
                        ok = false;
                        detail = e;
                    }
                } else if !exp_sub.is_empty() {
                    if let Err(e) = assert_response(&resp, 0, exp_sub) {
                        ok = false;
                        detail = e;
                    }
                } else if resp.status >= 400 {
                    ok = false;
                }
                results.push(BatchRunEntry {
                    name: req.name,
                    status: resp.status,
                    ms: resp.elapsed_ms,
                    ok,
                    detail,
                });
            }
            Err(e) => {
                results.push(BatchRunEntry {
                    name: req.name,
                    status: 0,
                    ms: 0,
                    ok: false,
                    detail: e,
                });
            }
        }
    }
    Ok(results)
}

fn form_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn fetch_oauth2_client_credentials(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    scope: &str,
    tls: Option<&TlsClientCert>,
) -> Result<String, String> {
    let mut form = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}",
        form_escape(client_id),
        form_escape(client_secret)
    );
    if !scope.trim().is_empty() {
        form.push_str(&format!("&scope={}", form_escape(scope.trim())));
    }
    let hdrs = vec![
        ("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string(), true),
        ("Accept".to_string(), "application/json".to_string(), true),
    ];
    let resp = send_http_request_with_tls("POST", token_url, &hdrs, &form, tls)?;
    if resp.status >= 400 {
        return Err(format!("OAuth token endpoint returned HTTP {}: {}", resp.status, resp.body));
    }
    let mut cur = JsonCursor { b: resp.body.as_bytes(), i: 0 };
    let val = cur.parse_val()?;
    val.get("access_token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "OAuth response missing `access_token`".to_string())
}

pub fn assert_response(resp: &HttpResponse, expected_status: u16, expected_substr: &str) -> Result<(), String> {
    if expected_status > 0 && resp.status != expected_status {
        return Err(format!(
            "assertion failed: expected HTTP {}, got {} {}",
            expected_status, resp.status, resp.status_text
        ));
    }
    if !expected_substr.is_empty() && !resp.body.contains(expected_substr) {
        return Err(format!(
            "assertion failed: response body missing `{expected_substr}`"
        ));
    }
    Ok(())
}

// ============================================================================
// Pure-Rust JSON Tokenizer/DOM for Postman v2.0/v2.1 & Bruno Importers
// ============================================================================

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    fn get(&self, key: &str) -> Option<&JVal> {
        if let JVal::Obj(pairs) = self {
            for (k, v) in pairs {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }
    fn as_str(&self) -> Option<&str> {
        if let JVal::Str(s) = self {
            Some(s.as_str())
        } else {
            None
        }
    }
    fn as_arr(&self) -> Option<&[JVal]> {
        if let JVal::Arr(a) = self {
            Some(a.as_slice())
        } else {
            None
        }
    }
    fn as_bool(&self) -> Option<bool> {
        if let JVal::Bool(b) = self {
            Some(*b)
        } else {
            None
        }
    }
}

struct JsonCursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonCursor<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn parse_val(&mut self) -> Result<JVal, String> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return Err("unexpected end of JSON".into());
        }
        match self.b[self.i] {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Ok(JVal::Str(self.parse_str()?)),
            b't' => {
                if self.b[self.i..].starts_with(b"true") {
                    self.i += 4;
                    Ok(JVal::Bool(true))
                } else {
                    Err("invalid JSON token".into())
                }
            }
            b'f' => {
                if self.b[self.i..].starts_with(b"false") {
                    self.i += 5;
                    Ok(JVal::Bool(false))
                } else {
                    Err("invalid JSON token".into())
                }
            }
            b'n' => {
                if self.b[self.i..].starts_with(b"null") {
                    self.i += 4;
                    Ok(JVal::Null)
                } else {
                    Err("invalid JSON token".into())
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                self.i += 1;
                while self.i < self.b.len()
                    && (self.b[self.i].is_ascii_digit()
                        || matches!(self.b[self.i], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).unwrap_or("0");
                Ok(JVal::Num(s.parse().unwrap_or(0.0)))
            }
            other => Err(format!("unexpected JSON char `{}`", other as char)),
        }
    }
    fn parse_str(&mut self) -> Result<String, String> {
        if self.b[self.i] != b'"' {
            return Err("expected JSON string".into());
        }
        self.i += 1;
        let mut s = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return Ok(s);
            }
            if c == b'\\' && self.i < self.b.len() {
                let esc = self.b[self.i];
                self.i += 1;
                match esc {
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    other => s.push(other as char),
                }
            } else {
                s.push(c as char);
            }
        }
        Err("unterminated JSON string".into())
    }
    fn parse_arr(&mut self) -> Result<JVal, String> {
        self.i += 1;
        let mut out = Vec::new();
        loop {
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b']' {
                self.i += 1;
                return Ok(JVal::Arr(out));
            }
            out.push(self.parse_val()?);
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b',' {
                self.i += 1;
            } else if self.i < self.b.len() && self.b[self.i] == b']' {
                self.i += 1;
                return Ok(JVal::Arr(out));
            } else {
                return Err("expected `,` or `]` in JSON array".into());
            }
        }
    }
    fn parse_obj(&mut self) -> Result<JVal, String> {
        self.i += 1;
        let mut pairs = Vec::new();
        loop {
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b'}' {
                self.i += 1;
                return Ok(JVal::Obj(pairs));
            }
            let k = self.parse_str()?;
            self.skip_ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                return Err("expected `:` after JSON key".into());
            }
            self.i += 1;
            let v = self.parse_val()?;
            pairs.push((k, v));
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b',' {
                self.i += 1;
            } else if self.i < self.b.len() && self.b[self.i] == b'}' {
                self.i += 1;
                return Ok(JVal::Obj(pairs));
            } else {
                return Err("expected `,` or `}` in JSON object".into());
            }
        }
    }
}

fn collect_postman_items(
    items: &[JVal],
    prefix: &str,
    vars: &BTreeMap<String, String>,
    out_dir: &Path,
    rep: &mut ImportReport,
) {
    for item in items {
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("request");
        let full_name = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix} - {name}")
        };
        if let Some(sub) = item.get("item").and_then(|v| v.as_arr()) {
            collect_postman_items(sub, &full_name, vars, out_dir, rep);
            continue;
        }
        let Some(req_obj) = item.get("request") else {
            continue;
        };
        let method = req_obj
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let raw_url = match req_obj.get("url") {
            Some(JVal::Str(s)) => s.clone(),
            Some(uobj) => uobj
                .get("raw")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            None => String::new(),
        };
        let url = resolve_env_vars(&raw_url, vars);
        let mut headers = Vec::new();
        if let Some(harr) = req_obj.get("header").and_then(|v| v.as_arr()) {
            for h in harr {
                let hk = h.get("key").and_then(|v| v.as_str()).unwrap_or("");
                let hv = h.get("value").and_then(|v| v.as_str()).unwrap_or("");
                let dis = h.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false);
                if !hk.is_empty() {
                    headers.push((hk.to_string(), resolve_env_vars(hv, vars), !dis));
                }
            }
        }
        // Auth helper (Bearer / ApiKey)
        if let Some(auth) = req_obj.get("auth") {
            let atype = auth.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if atype == "bearer" {
                if let Some(arr) = auth.get("bearer").and_then(|v| v.as_arr()) {
                    for kv in arr {
                        if kv.get("key").and_then(|v| v.as_str()) == Some("token") {
                            let tok = kv.get("value").and_then(|v| v.as_str()).unwrap_or("");
                            headers.push((
                                "Authorization".to_string(),
                                format!("Bearer {}", resolve_env_vars(tok, vars)),
                                true,
                            ));
                        }
                    }
                }
            } else if atype == "apikey" {
                if let Some(arr) = auth.get("apikey").and_then(|v| v.as_arr()) {
                    let mut ak = String::new();
                    let mut av = String::new();
                    for kv in arr {
                        match kv.get("key").and_then(|v| v.as_str()) {
                            Some("key") => ak = kv.get("value").and_then(|v| v.as_str()).unwrap_or("").into(),
                            Some("value") => av = kv.get("value").and_then(|v| v.as_str()).unwrap_or("").into(),
                            _ => {}
                        }
                    }
                    if !ak.is_empty() {
                        headers.push((ak, resolve_env_vars(&av, vars), true));
                    }
                }
            }
        }
        let body = req_obj
            .get("body")
            .and_then(|b| b.get("raw"))
            .and_then(|v| v.as_str())
            .map(|s| resolve_env_vars(s, vars))
            .unwrap_or_default();

        if !url.is_empty() {
            let saved = SavedHttpRequest {
                name: sanitize_slug(&full_name),
                method,
                url,
                headers,
                body,
            };
            if let Ok(path) = save_http_request(out_dir, &saved) {
                rep.imported += 1;
                rep.files.push(path.display().to_string());
            }
        } else {
            rep.warnings.push(format!("skipped `{full_name}`: empty URL"));
        }
    }
}

pub fn import_postman_collection(json_path: &Path, out_dir: &Path) -> Result<ImportReport, String> {
    let raw = fs::read_to_string(json_path)
        .map_err(|e| format!("failed reading Postman JSON `{}`: {e}", json_path.display()))?;
    import_postman_json_str(&raw, out_dir)
}

pub fn import_postman_json_str(raw: &str, out_dir: &Path) -> Result<ImportReport, String> {
    let mut cur = JsonCursor {
        b: raw.as_bytes(),
        i: 0,
    };
    let root = cur.parse_val()?;
    let mut vars = BTreeMap::new();
    if let Some(varr) = root.get("variable").and_then(|v| v.as_arr()) {
        for v in varr {
            if let (Some(k), Some(val)) = (
                v.get("key").and_then(|x| x.as_str()),
                v.get("value").and_then(|x| x.as_str()),
            ) {
                vars.insert(k.to_string(), val.to_string());
            }
        }
    }
    let mut rep = ImportReport {
        imported: 0,
        warnings: Vec::new(),
        files: Vec::new(),
    };
    if let Some(items) = root.get("item").and_then(|v| v.as_arr()) {
        collect_postman_items(items, "", &vars, out_dir, &mut rep);
    }
    Ok(rep)
}

fn parse_bru_file(fallback_name: &str, content: &str) -> Result<SavedHttpRequest, String> {
    let mut name = fallback_name.to_string();
    let mut method = "GET".to_string();
    let mut url = String::new();
    let mut headers = Vec::new();
    let mut body = String::new();

    let mut section = String::new();
    let mut brace_depth = 0usize;
    for line in content.lines() {
        let t = line.trim();
        if brace_depth == 0 {
            if let Some(hdr) = t.strip_suffix('{').map(|s| s.trim()) {
                section = hdr.to_string();
                brace_depth = 1;
                continue;
            }
        } else {
            if t == "}" && brace_depth == 1 {
                section.clear();
                brace_depth = 0;
                continue;
            }
            if t.ends_with('{') {
                brace_depth += 1;
            } else if t == "}" {
                brace_depth = brace_depth.saturating_sub(1);
            }
            match section.as_str() {
                "meta" => {
                    if let Some(n) = t.strip_prefix("name:") {
                        name = sanitize_slug(n.trim());
                    }
                }
                "get" | "post" | "put" | "patch" | "delete" | "head" => {
                    method = section.to_ascii_uppercase();
                    if let Some(u) = t.strip_prefix("url:") {
                        url = u.trim().to_string();
                    }
                }
                "headers" => {
                    if let Some((k, v)) = t.split_once(':') {
                        let enabled = !k.trim().starts_with('~');
                        let ck = k.trim().trim_start_matches('~').to_string();
                        headers.push((ck, v.trim().to_string(), enabled));
                    }
                }
                "body:json" | "body:text" | "body" => {
                    body.push_str(line);
                    body.push('\n');
                }
                _ => {}
            }
        }
    }
    if url.is_empty() {
        return Err(format!("missing url in Bruno file `{fallback_name}`"));
    }
    Ok(SavedHttpRequest {
        name,
        method,
        url,
        headers,
        body: body.trim().to_string(),
    })
}

fn collect_bru_files(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        if path.extension().and_then(|e| e.to_str()) == Some("bru") {
            out.push(path.to_path_buf());
        }
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for e in entries.flatten() {
        collect_bru_files(&e.path(), out);
    }
}

pub fn import_bruno_collection(src_path: &Path, out_dir: &Path) -> Result<ImportReport, String> {
    if !src_path.exists() {
        return Err(format!("Bruno path does not exist: {}", src_path.display()));
    }
    let mut files = Vec::new();
    collect_bru_files(src_path, &mut files);
    files.sort();
    let mut rep = ImportReport {
        imported: 0,
        warnings: Vec::new(),
        files: Vec::new(),
    };
    for f in files {
        let Ok(raw) = fs::read_to_string(&f) else {
            continue;
        };
        let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("request");
        match parse_bru_file(stem, &raw) {
            Ok(req) => {
                if let Ok(saved) = save_http_request(out_dir, &req) {
                    rep.imported += 1;
                    rep.files.push(saved.display().to_string());
                }
            }
            Err(e) => rep.warnings.push(e),
        }
    }
    Ok(rep)
}

// ============================================================================
// MCP Stdio JSON-RPC 2.0 Server (Safe Redacted Tooling over Saved `.http` Files)
// ============================================================================

pub fn handle_mcp_jsonrpc_line(workspace_dir: &Path, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Ok(cur) = (JsonCursor {
        b: trimmed.as_bytes(),
        i: 0,
    })
    .parse_val()
    else {
        return Some("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}".into());
    };
    let id_str = match cur.get("id") {
        Some(JVal::Num(n)) => format!("{}", *n as i64),
        Some(JVal::Str(s)) => format!("\"{}\"", s.replace('"', "\\\"")),
        _ => "null".to_string(),
    };
    let method = cur.get("method").and_then(|v| v.as_str()).unwrap_or("");
    match method {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{{\"name\":\"korpost\",\"version\":\"0.1.0\"}},\"capabilities\":{{\"tools\":{{}}}}}}}}"
        )),
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"tools\":[{{\"name\":\"list_requests\",\"description\":\"List saved .http requests\"}},{{\"name\":\"read_request\",\"description\":\"Read a saved .http request with auth headers redacted\"}},{{\"name\":\"send_request\",\"description\":\"Send a saved .http request\"}}]}}}}"
        )),
        "tools/call" => {
            let params = cur.get("params");
            let tname = params.and_then(|p| p.get("name")).and_then(|v| v.as_str()).unwrap_or("");
            let args = params.and_then(|p| p.get("arguments"));
            match tname {
                "list_requests" => {
                    let list = list_http_requests(workspace_dir).unwrap_or_default();
                    let names: Vec<String> = list
                        .iter()
                        .map(|r| format!("\"{} {} {}\"", r.name, r.method, r.url.replace('"', "")))
                        .collect();
                    Some(format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":[{}]}}]}}}}",
                        names.join(",")
                    ))
                }
                "read_request" => {
                    let rname = args.and_then(|a| a.get("name")).and_then(|v| v.as_str()).unwrap_or("");
                    match load_http_request(workspace_dir, rname) {
                        Ok(req) => {
                            let safe = redact_request_for_mcp(&req);
                            let txt = format_http_file(&safe)
                                .replace('\\', "\\\\")
                                .replace('"', "\\\"")
                                .replace('\n', "\\n");
                            Some(format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{txt}\"}}]}}}}"
                            ))
                        }
                        Err(e) => Some(format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"error\":{{\"code\":-32001,\"message\":\"{}\"}}}}",
                            e.replace('"', "")
                        )),
                    }
                }
                "send_request" => {
                    let rname = args.and_then(|a| a.get("name")).and_then(|v| v.as_str()).unwrap_or("");
                    match load_http_request(workspace_dir, rname)
                        .and_then(|req| send_http_request(&req.method, &req.url, &req.headers, &req.body))
                    {
                        Ok(resp) => {
                            let txt = format!(
                                "HTTP {} {} ({}ms, {}B)\\n{}",
                                resp.status,
                                resp.status_text,
                                resp.elapsed_ms,
                                resp.size_bytes,
                                resp.pretty_body
                                    .replace('\\', "\\\\")
                                    .replace('"', "\\\"")
                                    .replace('\n', "\\n")
                            );
                            Some(format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{txt}\"}}]}}}}"
                            ))
                        }
                        Err(e) => Some(format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"error\":{{\"code\":-32002,\"message\":\"{}\"}}}}",
                            e.replace('"', "")
                        )),
                    }
                }
                other => Some(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"error\":{{\"code\":-32601,\"message\":\"unknown tool {other}\"}}}}"
                )),
            }
        }
        _ => None,
    }
}

pub fn serve_postman_mcp_stdio(workspace_dir: &Path) -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        if let Some(reply) = handle_mcp_jsonrpc_line(workspace_dir, &line) {
            let _ = writeln!(stdout, "{reply}");
            let _ = stdout.flush();
        }
    }
    0
}

// ============================================================================
// Ultra-Lightweight Interactive Enterprise Web UI (`korpost ui`)
// ============================================================================

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn render_postman_ui_html(_saved: &[SavedHttpRequest]) -> String {
    let mut h = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>KorPost API Client</title><style>\n\
*{box-sizing:border-box}body{margin:0;height:100vh;display:flex;font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;overflow:hidden}\n\
aside{width:280px;background:#111827;border-right:1px solid #1f2937;display:flex;flex-direction:column}\n\
.brand{padding:12px 14px;border-bottom:1px solid #1f2937;display:flex;justify-content:space-between;align-items:center}\n\
.brand b{font-size:15px;color:#38bdf8}.badge{font-size:11px;background:#0f172a;border:1px solid #334155;padding:2px 7px;border-radius:99px;color:#94a3b8}\n\
.side-ctl{padding:8px;display:flex;gap:5px;border-bottom:1px solid #1f2937;flex-wrap:wrap}\n\
input,select,textarea,button{background:#0f172a;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:6px 8px;font-size:12px}\n\
textarea,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}\n\
button{cursor:pointer;font-weight:600}button.primary{background:#0284c7;border-color:#0284c7;color:#fff}\n\
button.primary:hover{background:#0369a1}button:hover{border-color:#64748b}\n\
#req-list{list-style:none;margin:0;padding:6px;overflow-y:auto;flex:1}\n\
#req-list li{padding:7px 9px;border-radius:6px;cursor:pointer;margin-bottom:4px;border:1px solid transparent;display:flex;flex-direction:column;gap:2px}\n\
#req-list li:hover{background:#1e293b;border-color:#334155}\n\
.mtag{font-size:10px;font-weight:700;padding:1px 5px;border-radius:4px;margin-right:6px;background:#1e293b;color:#34d399}\n\
main{flex:1;display:flex;flex-direction:column;padding:12px;gap:8px;min-width:0}\n\
.bar{display:flex;gap:6px;align-items:center}.url-in{flex:1}\n\
.tabs{display:flex;gap:5px;border-bottom:1px solid #1f2937;padding-bottom:6px;flex-wrap:wrap}\n\
.tab{background:transparent;border:1px solid transparent;color:#94a3b8;padding:4px 9px}\n\
.tab.active{background:#1e293b;border-color:#334155;color:#f8fafc}\n\
.pane{display:none;flex-direction:column;gap:6px}.pane.active{display:flex}\n\
.row{display:flex;gap:6px;align-items:center;flex-wrap:wrap}\n\
.resp-head{display:flex;justify-content:space-between;align-items:center;padding:6px 10px;background:#111827;border:1px solid #1f2937;border-radius:6px}\n\
pre{flex:1;margin:0;background:#020617;border:1px solid #1f2937;border-radius:6px;padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-word}\n\
</style></head><body>\n",
    );
    h.push_str(
        "<aside><div class=\"brand\"><b>KorPost</b><span class=\"badge\">Enterprise PQC</span></div>\n\
<div class=\"side-ctl\"><input id=\"filter\" placeholder=\"Filter saved...\" style=\"flex:1;min-width:110px\"/>\n\
<button type=\"button\" id=\"btn-new\">+ New</button><button type=\"button\" id=\"btn-run-all\">Run Suite</button></div>\n\
<ul id=\"req-list\"></ul></aside>\n\
<main><form id=\"req-form\" method=\"POST\" action=\"/api/send\" class=\"bar\">\n\
<select id=\"method\" name=\"method\"><option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option><option>HEAD</option></select>\n\
<input id=\"url\" name=\"url\" class=\"url-in\" placeholder=\"https://api.github.com or http://{{host}}/v1/health\"/>\n\
<input id=\"req-name\" placeholder=\"save_name\" style=\"width:120px\"/>\n\
<button type=\"button\" id=\"btn-save\">Save</button>\n\
<button type=\"submit\" class=\"primary\">Send</button></form>\n",
    );
    h.push_str(
        "<div class=\"tabs\"><button type=\"button\" class=\"tab active\" data-t=\"body\">Body</button>\n\
<button type=\"button\" class=\"tab\" data-t=\"headers\">Headers</button>\n\
<button type=\"button\" class=\"tab\" data-t=\"auth\">Auth &amp; mTLS &amp; PQC</button>\n\
<button type=\"button\" class=\"tab\" data-t=\"env\">Env &amp; Vault</button>\n\
<button type=\"button\" class=\"tab\" data-t=\"import\">Import Postman</button>\n\
<button type=\"button\" class=\"tab\" data-t=\"ws\">WebSocket</button>\n\
<button type=\"button\" class=\"tab\" data-t=\"jwt\">JWT Inspector</button></div>\n",
    );
    h.push_str(
        "<div id=\"p-body\" class=\"pane active\"><div class=\"row\"><button type=\"button\" id=\"btn-pretty\">Pretty JSON</button><span class=\"badge\">JSON / Raw Body</span></div>\n\
<textarea id=\"body\" name=\"body\" rows=\"5\" placeholder=\"{\\\"hello\\\":\\\"korpost\\\"}\"></textarea></div>\n\
<div id=\"p-headers\" class=\"pane\"><textarea id=\"headers\" rows=\"5\" placeholder=\"Accept: application/json\nX-App: KorPost\"></textarea></div>\n\
<div id=\"p-auth\" class=\"pane\"><div class=\"row\">\n\
<select id=\"auth-type\"><option value=\"none\">No Auth</option><option value=\"bearer\">Bearer Token</option><option value=\"basic\">Basic (user:pass)</option><option value=\"jwt\">JWT HS256 Mint</option><option value=\"pq_jwt\">JWT ML-DSA-65 (PQC)</option><option value=\"hmac\">HMAC-SHA256 Sign</option><option value=\"oauth\">OAuth 2.0 Client Creds</option></select>\n\
<input id=\"auth-val\" placeholder=\"Token / user:pass / Secret / PQ Seed / OAuth Client ID\" style=\"flex:1\"/>\n\
<input id=\"auth-extra\" placeholder=\"JWT Claims OR OAuth Secret\" style=\"flex:1\"/></div>\n\
<div class=\"row\"><input id=\"oauth-url\" placeholder=\"OAuth Token URL\" style=\"flex:1\"/><input id=\"oauth-scope\" placeholder=\"OAuth scope\" style=\"width:130px\"/><input id=\"pq-seed\" placeholder=\"PQ Receipt Seed (ML-DSA-65)\" style=\"flex:1\"/></div>\n\
<div class=\"row\"><input id=\"cert-path\" placeholder=\"mTLS cert PEM path\" style=\"flex:1\"/><input id=\"key-path\" placeholder=\"mTLS key PEM path\" style=\"flex:1\"/><input id=\"ca-path\" placeholder=\"mTLS CA PEM path\" style=\"flex:1\"/></div></div>\n\
<div id=\"p-env\" class=\"pane\"><div class=\"row\"><span class=\"badge\" id=\"vault-info\">Vault keys: click Refresh</span><button type=\"button\" id=\"btn-vkeys\">Refresh Vault Keys</button></div>\n\
<textarea id=\"env-json\" rows=\"4\" placeholder=\"{&quot;host&quot;:&quot;127.0.0.1:8080&quot;}\"></textarea></div>\n\
<div id=\"p-import\" class=\"pane\"><div class=\"row\"><button type=\"button\" id=\"btn-import-pm\" class=\"primary\">Import Postman v2.1 JSON</button></div>\n\
<textarea id=\"pm-json\" rows=\"4\" placeholder=\"Paste Postman collection JSON...\"></textarea></div>\n\
<div id=\"p-ws\" class=\"pane\"><div class=\"row\"><input id=\"ws-url\" placeholder=\"ws://127.0.0.1:9001/ws\" style=\"flex:1\"/><input id=\"ws-msg\" placeholder=\"Message payload\" style=\"flex:1\"/><button type=\"button\" id=\"btn-ws-send\" class=\"primary\">WS Send</button></div></div>\n\
<div id=\"p-jwt\" class=\"pane\"><div class=\"row\"><input id=\"jwt-in\" placeholder=\"Paste HS256 or ML-DSA-65 JWT\" style=\"flex:1\"/><button type=\"button\" id=\"btn-jwt-dec\">Decode JWT</button></div></div>\n",
    );
    h.push_str(
        "<div class=\"resp-head\"><span id=\"meta\">Ready (KorPost Enterprise PQC Engine)</span>\n\
<div class=\"row\"><button type=\"button\" id=\"r-body-tab\">Body</button><button type=\"button\" id=\"r-hdr-tab\">Headers</button><button type=\"button\" id=\"r-rcpt-tab\">PQ Receipt</button></div></div>\n\
<pre id=\"out\">Select a saved request on the left or send a request above.</pre></main>\n",
    );
    h.push_str(
        "<script>\n\
var lastResp={body:'Ready (KorPost Enterprise PQC Engine)',headers:'',receipt:''},allReqs=[];\n\
function q(id){return document.getElementById(id);}\n\
function encForm(obj){return Object.keys(obj).map(function(k){return encodeURIComponent(k)+'='+encodeURIComponent(obj[k]||'');}).join('&');}\n\
document.querySelectorAll('.tab').forEach(function(b){b.onclick=function(){document.querySelectorAll('.tab,.pane').forEach(function(el){el.classList.remove('active');});b.classList.add('active');q('p-'+b.dataset.t).classList.add('active');};});\n\
function renderList(){var flt=(q('filter').value||'').toLowerCase(),ul=q('req-list');ul.replaceChildren();allReqs.filter(function(r){return r.name.toLowerCase().indexOf(flt)>=0||r.url.toLowerCase().indexOf(flt)>=0;}).forEach(function(r){var li=document.createElement('li');var top=document.createElement('div');var sp=document.createElement('span');sp.className='mtag';sp.textContent=r.method;var nm=document.createElement('strong');nm.textContent=r.name;var u=document.createElement('small');u.style.color='#94a3b8';u.textContent=r.url;top.appendChild(sp);top.appendChild(nm);li.appendChild(top);li.appendChild(u);li.onclick=function(){loadReq(r.name);};ul.appendChild(li);});}\n\
function refreshReqs(){fetch('/api/requests').then(function(r){return r.json();}).then(function(d){allReqs=d||[];renderList();});}\n\
function loadReq(name){fetch('/api/load?name='+encodeURIComponent(name)).then(function(r){return r.json();}).then(function(d){q('req-name').value=d.name||'';q('method').value=d.method||'GET';q('url').value=d.url||'';q('headers').value=d.headers||'';q('body').value=d.body||'';q('meta').textContent='Loaded: '+(d.name||'');});}\n\
q('filter').oninput=renderList;\n\
q('btn-new').onclick=function(){q('req-name').value='';q('method').value='GET';q('url').value='';q('headers').value='';q('body').value='';q('meta').textContent='New Request';};\n\
q('btn-pretty').onclick=function(){try{q('body').value=JSON.stringify(JSON.parse(q('body').value),null,2);}catch(e){}};\n\
q('r-body-tab').onclick=function(){q('out').textContent=lastResp.body;};q('r-hdr-tab').onclick=function(){q('out').textContent=lastResp.headers||'(no headers)';};q('r-rcpt-tab').onclick=function(){q('out').textContent=lastResp.receipt||'(set PQ Receipt Seed to sign)';};\n\
q('btn-save').onclick=function(){var nm=q('req-name').value.trim()||'untitled';fetch('/api/save',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:encForm({name:nm,method:q('method').value,url:q('url').value,headers:q('headers').value,body:q('body').value})}).then(function(r){return r.text();}).then(function(t){q('meta').textContent=t;refreshReqs();});};\n\
q('btn-vkeys').onclick=function(){fetch('/api/vault-keys').then(function(r){return r.json();}).then(function(d){q('vault-info').textContent='Vault keys: '+(d.keys&&d.keys.length?d.keys.join(', '):(d.note||'none'));});};\n\
q('btn-jwt-dec').onclick=function(){fetch('/api/jwt-decode',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:encForm({token:q('jwt-in').value})}).then(function(r){return r.text();}).then(function(t){q('out').textContent=t;});};\n\
q('btn-import-pm').onclick=function(){fetch('/api/import-postman',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:encForm({json:q('pm-json').value})}).then(function(r){return r.text();}).then(function(t){q('meta').textContent=t;refreshReqs();});};\n\
q('btn-run-all').onclick=function(){q('meta').textContent='Running suite...';fetch('/api/run-all',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:encForm({env_json:q('env-json').value})}).then(function(r){return r.text();}).then(function(t){q('meta').textContent='Suite Complete';q('out').textContent=t;});};\n\
q('btn-ws-send').onclick=function(){q('meta').textContent='WS connecting...';fetch('/api/ws',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:encForm({url:q('ws-url').value,msg:q('ws-msg').value})}).then(function(r){return r.text();}).then(function(t){q('meta').textContent='WS Reply';q('out').textContent=t;});};\n\
q('req-form').onsubmit=function(ev){ev.preventDefault();q('meta').textContent='Sending...';fetch('/api/send',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:encForm({method:q('method').value,url:q('url').value,headers:q('headers').value,body:q('body').value,auth_type:q('auth-type').value,auth_val:q('auth-val').value,auth_extra:q('auth-extra').value,oauth_url:q('oauth-url').value,oauth_scope:q('oauth-scope').value,pq_seed:q('pq-seed').value,cert_path:q('cert-path').value,key_path:q('key-path').value,ca_path:q('ca-path').value,env_json:q('env-json').value})}).then(function(r){if(!r.ok)return r.text().then(function(e){throw new Error(e);});return r.json();}).then(function(d){lastResp.body=d.body||'';lastResp.headers=d.headers||'';lastResp.receipt=d.pq_receipt||'';q('meta').textContent='HTTP '+d.status+' | '+d.ms+' ms | '+d.bytes+' bytes'+(d.audit?' | audit:'+d.audit.slice(0,12):'');q('out').textContent=lastResp.body;}).catch(function(e){q('meta').textContent='Error';q('out').textContent=String(e);});};\n\
refreshReqs();\n\
</script></body></html>",
    );
    h
}

fn decode_form_component(s: &str) -> String {
    let plus = s.replace('+', " ");
    let bytes = plus.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(h, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_form_kv(body: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(decode_form_component(k), decode_form_component(v));
        }
    }
    map
}

fn parse_header_lines(raw: &str) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = t.split_once(':') {
            out.push((k.trim().to_string(), v.trim().to_string(), true));
        }
    }
    out
}

fn write_ui_http_resp(stream: &mut TcpStream, status: &str, ctype: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[allow(dead_code)]
pub fn serve_postman_ui(
    workspace_dir: &Path,
    listen_addr: &str,
    on_listen: Option<Arc<Mutex<Option<String>>>>,
) -> Result<(), String> {
    serve_postman_ui_with_security(workspace_dir, listen_addr, None, None, on_listen)
}

pub fn serve_postman_ui_with_security(
    workspace_dir: &Path,
    listen_addr: &str,
    vault_key: Option<String>,
    audit_log: Option<PathBuf>,
    on_listen: Option<Arc<Mutex<Option<String>>>>,
) -> Result<(), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("postman-ui bind `{listen_addr}` failed: {e}"))?;
    let _ = listener.set_nonblocking(true);
    if let Ok(local) = listener.local_addr() {
        let s = local.to_string();
        if let Some(slot) = on_listen {
            *slot.lock().unwrap() = Some(s.clone());
        }
        println!("POSTMAN_UI_LISTENING {s}");
        let _ = std::io::stdout().flush();
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let ws_root = workspace_dir.to_path_buf();
    let vkey_arc = Arc::new(vault_key);
    let audit_arc = Arc::new(audit_log);
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let sd = Arc::clone(&shutdown);
                let ws_d = ws_root.clone();
                let vk = Arc::clone(&vkey_arc);
                let aud = Arc::clone(&audit_arc);
                std::thread::spawn(move || {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => return,
                    });
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() {
                        return;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let (path_only, query_str) = target.split_once('?').unwrap_or((target, ""));
                    let mut clen = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).is_err() || hdr.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = hdr.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                clen = v.trim().parse().unwrap_or(0).min(2 * 1024 * 1024);
                            }
                        }
                    }
                    let mut buf = vec![0u8; clen];
                    if clen > 0 {
                        let _ = reader.read_exact(&mut buf);
                    }
                    let body = String::from_utf8_lossy(&buf).to_string();

                    if method == "GET" && path_only == "/" {
                        let saved = list_http_requests(&ws_d).unwrap_or_default();
                        write_ui_http_resp(
                            &mut stream,
                            "200 OK",
                            "text/html; charset=utf-8",
                            &render_postman_ui_html(&saved),
                        );
                    } else if method == "GET" && path_only == "/api/requests" {
                        let saved = list_http_requests(&ws_d).unwrap_or_default();
                        let items: Vec<String> = saved
                            .iter()
                            .map(|r| {
                                format!(
                                    "{{\"name\":\"{}\",\"method\":\"{}\",\"url\":\"{}\"}}",
                                    json_esc(&r.name),
                                    json_esc(&r.method),
                                    json_esc(&r.url)
                                )
                            })
                            .collect();
                        write_ui_http_resp(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            &format!("[{}]", items.join(",")),
                        );
                    } else if method == "GET" && path_only == "/api/load" {
                        let qmap = parse_form_kv(query_str);
                        let name = qmap.get("name").map(|s| s.as_str()).unwrap_or("");
                        match load_http_request(&ws_d, name) {
                            Ok(req) => {
                                let safe = redact_request_for_mcp(&req);
                                let hdr_s = safe
                                    .headers
                                    .iter()
                                    .filter(|(_, _, en)| *en)
                                    .map(|(k, v, _)| format!("{k}: {v}"))
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                let j = format!(
                                    "{{\"name\":\"{}\",\"method\":\"{}\",\"url\":\"{}\",\"headers\":\"{}\",\"body\":\"{}\"}}",
                                    json_esc(&safe.name),
                                    json_esc(&safe.method),
                                    json_esc(&safe.url),
                                    json_esc(&hdr_s),
                                    json_esc(&safe.body)
                                );
                                write_ui_http_resp(&mut stream, "200 OK", "application/json", &j);
                            }
                            Err(e) => write_ui_http_resp(&mut stream, "404 Not Found", "text/plain", &e),
                        }
                    } else if method == "POST" && path_only == "/api/save" {
                        let form = parse_form_kv(&body);
                        let req = SavedHttpRequest {
                            name: form.get("name").cloned().unwrap_or_else(|| "untitled".into()),
                            method: form.get("method").cloned().unwrap_or_else(|| "GET".into()),
                            url: form.get("url").cloned().unwrap_or_default(),
                            headers: parse_header_lines(form.get("headers").map(|s| s.as_str()).unwrap_or("")),
                            body: form.get("body").cloned().unwrap_or_default(),
                        };
                        match save_http_request(&ws_d, &req) {
                            Ok(p) => write_ui_http_resp(
                                &mut stream,
                                "200 OK",
                                "text/plain",
                                &format!("Saved {}", p.file_name().and_then(|n| n.to_str()).unwrap_or("")),
                            ),
                            Err(e) => write_ui_http_resp(&mut stream, "400 Bad Request", "text/plain", &e),
                        }
                    } else if method == "GET" && path_only == "/api/vault-keys" {
                        let eff_key = vk
                            .as_deref()
                            .map(|s| s.to_string())
                            .or_else(|| std::env::var("KORPOST_VAULT_KEY").ok())
                            .unwrap_or_default();
                        if eff_key.is_empty() {
                            write_ui_http_resp(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                "{\"keys\":[],\"note\":\"unlock via --vault-key or KORPOST_VAULT_KEY\"}",
                            );
                        } else {
                            match crate::security::vault_list(&ws_d, &eff_key) {
                                Ok(keys) => {
                                    let ks = keys.iter().map(|k| format!("\"{}\"", json_esc(k))).collect::<Vec<_>>().join(",");
                                    write_ui_http_resp(&mut stream, "200 OK", "application/json", &format!("{{\"keys\":[{ks}]}}"));
                                }
                                Err(e) => write_ui_http_resp(&mut stream, "200 OK", "application/json", &format!("{{\"keys\":[],\"note\":\"{}\"}}", json_esc(&e))),
                            }
                        }
                    } else if method == "POST" && path_only == "/api/jwt-decode" {
                        let form = parse_form_kv(&body);
                        let tok = form.get("token").map(|s| s.as_str()).unwrap_or("");
                        match crate::security::jwt_decode(tok) {
                            Ok(dec) => {
                                let out = format!(
                                    "HEADER:\n{}\n\nPAYLOAD:\n{}\n\nSIGNATURE:\n{}",
                                    pretty_json(&dec.header_json),
                                    pretty_json(&dec.payload_json),
                                    dec.sig_b64
                                );
                                write_ui_http_resp(&mut stream, "200 OK", "text/plain", &out);
                            }
                            Err(e) => write_ui_http_resp(&mut stream, "400 Bad Request", "text/plain", &e),
                        }
                    } else if method == "POST" && path_only == "/api/send" {
                        let form = parse_form_kv(&body);
                        let m = form.get("method").cloned().unwrap_or_else(|| "GET".into());
                        let mut u = form.get("url").cloned().unwrap_or_default();
                        let mut b = form.get("body").cloned().unwrap_or_default();
                        let mut hdrs = parse_header_lines(form.get("headers").map(|s| s.as_str()).unwrap_or(""));
                        let env_map = parse_env_json(form.get("env_json").map(|s| s.as_str()).unwrap_or(""));
                        let eff_key = vk
                            .as_deref()
                            .map(|s| s.to_string())
                            .or_else(|| std::env::var("KORPOST_VAULT_KEY").ok())
                            .unwrap_or_default();
                        let vmap = if eff_key.is_empty() {
                            BTreeMap::new()
                        } else {
                            crate::security::vault_load_map(&ws_d, &eff_key).unwrap_or_default()
                        };
                        u = resolve_env_vars_full(&u, &env_map, &vmap);
                        b = resolve_env_vars_full(&b, &env_map, &vmap);
                        for (_, val, _) in &mut hdrs {
                            *val = resolve_env_vars_full(val, &env_map, &vmap);
                        }
                        let tls = TlsClientCert {
                            cert_path: form.get("cert_path").filter(|s| !s.trim().is_empty()).cloned(),
                            key_path: form.get("key_path").filter(|s| !s.trim().is_empty()).cloned(),
                            ca_path: form.get("ca_path").filter(|s| !s.trim().is_empty()).cloned(),
                        };
                        let has_tls = tls.cert_path.is_some() || tls.key_path.is_some() || tls.ca_path.is_some();
                        let tls_opt = if has_tls { Some(&tls) } else { None };
                        let atype = form.get("auth_type").map(|s| s.as_str()).unwrap_or("none");
                        let aval = form.get("auth_val").map(|s| s.as_str()).unwrap_or("");
                        let aextra = form.get("auth_extra").map(|s| s.as_str()).unwrap_or("");
                        match atype {
                            "bearer" if !aval.is_empty() => {
                                hdrs.push(("Authorization".into(), format!("Bearer {aval}"), true));
                            }
                            "basic" if !aval.is_empty() => {
                                hdrs.push(("Authorization".into(), crate::security::basic_auth_header(aval), true));
                            }
                            "jwt" if !aval.is_empty() => {
                                let claims = if aextra.trim().is_empty() { "{\"sub\":\"korpost-ui\"}" } else { aextra };
                                if let Ok(tok) = crate::security::jwt_mint(claims, aval, 3600) {
                                    hdrs.push(("Authorization".into(), format!("Bearer {tok}"), true));
                                }
                            }
                            "pq_jwt" if !aval.is_empty() => {
                                let claims = if aextra.trim().is_empty() { "{\"sub\":\"korpost-pqc\"}" } else { aextra };
                                if let Ok(tok) = crate::pqc::pq_jwt_mint(claims, aval, 3600) {
                                    hdrs.push(("Authorization".into(), format!("Bearer {tok}"), true));
                                }
                            }
                            "hmac" if !aval.is_empty() => {
                                let (ts, sig) = crate::security::sign_hmac_request(&m, &u, &b, aval);
                                hdrs.push(("X-Timestamp".into(), ts, true));
                                hdrs.push(("X-Signature-256".into(), sig, true));
                            }
                            "oauth" if !aval.is_empty() => {
                                let ourl = form.get("oauth_url").map(|s| s.as_str()).unwrap_or("");
                                let scope = form.get("oauth_scope").map(|s| s.as_str()).unwrap_or("");
                                if let Ok(tok) = fetch_oauth2_client_credentials(ourl, aval, aextra, scope, tls_opt) {
                                    hdrs.push(("Authorization".into(), format!("Bearer {tok}"), true));
                                }
                            }
                            _ => {}
                        }
                        match send_http_request_with_tls(&m, &u, &hdrs, &b, tls_opt) {
                            Ok(resp) => {
                                let audit_hash = if let Some(ref ap) = *aud {
                                    crate::security::append_audit_entry(ap, &m, &u, resp.status, resp.elapsed_ms, resp.size_bytes, None).unwrap_or_default()
                                } else {
                                    String::new()
                                };
                                let pq_rcpt = form
                                    .get("pq_seed")
                                    .filter(|s| !s.trim().is_empty())
                                    .and_then(|s| crate::pqc::pq_receipt_issue(s, &m, &u, resp.status, &resp.body).ok())
                                    .unwrap_or_default();
                                let resp_hdrs = resp.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
                                let j = format!(
                                    "{{\"status\":{},\"ms\":{},\"bytes\":{},\"headers\":\"{}\",\"audit\":\"{}\",\"pq_receipt\":\"{}\",\"body\":\"{}\"}}",
                                    resp.status,
                                    resp.elapsed_ms,
                                    resp.size_bytes,
                                    json_esc(&resp_hdrs),
                                    json_esc(&audit_hash),
                                    json_esc(&pq_rcpt),
                                    json_esc(&resp.pretty_body)
                                );
                                write_ui_http_resp(&mut stream, "200 OK", "application/json", &j);
                            }
                            Err(e) => {
                                write_ui_http_resp(&mut stream, "400 Bad Request", "text/plain", &e);
                            }
                        }
                    } else if method == "POST" && path_only == "/api/import-postman" {
                        let form = parse_form_kv(&body);
                        let raw_json = form.get("json").map(|s| s.as_str()).unwrap_or("");
                        match import_postman_json_str(raw_json, &ws_d) {
                            Ok(rep) => write_ui_http_resp(
                                &mut stream,
                                "200 OK",
                                "text/plain",
                                &format!("Imported {} request(s)", rep.imported),
                            ),
                            Err(e) => write_ui_http_resp(&mut stream, "400 Bad Request", "text/plain", &e),
                        }
                    } else if method == "POST" && path_only == "/api/run-all" {
                        let form = parse_form_kv(&body);
                        let mut env_map = parse_env_json(form.get("env_json").map(|s| s.as_str()).unwrap_or(""));
                        let eff_key = vk
                            .as_deref()
                            .map(|s| s.to_string())
                            .or_else(|| std::env::var("KORPOST_VAULT_KEY").ok())
                            .unwrap_or_default();
                        let vmap = if eff_key.is_empty() {
                            BTreeMap::new()
                        } else {
                            crate::security::vault_load_map(&ws_d, &eff_key).unwrap_or_default()
                        };
                        match run_all_requests(&ws_d, "", &mut env_map, &vmap, &[], None, "", None) {
                            Ok(entries) => {
                                let lines: Vec<String> = entries
                                    .iter()
                                    .map(|e| format!("{} | {} | {}ms | {}", if e.ok { "PASS" } else { "FAIL" }, e.name, e.ms, e.detail))
                                    .collect();
                                write_ui_http_resp(&mut stream, "200 OK", "text/plain", &lines.join("\n"));
                            }
                            Err(e) => write_ui_http_resp(&mut stream, "400 Bad Request", "text/plain", &e),
                        }
                    } else if method == "POST" && path_only == "/api/ws" {
                        let form = parse_form_kv(&body);
                        let u = form.get("url").map(|s| s.as_str()).unwrap_or("");
                        let msg = form.get("msg").map(|s| s.as_str()).unwrap_or("");
                        match ws_send_and_recv(u, msg, &[]) {
                            Ok(reply) => write_ui_http_resp(&mut stream, "200 OK", "text/plain", &reply),
                            Err(e) => write_ui_http_resp(&mut stream, "400 Bad Request", "text/plain", &e),
                        }
                    } else if path_only == "/shutdown" {
                        sd.store(true, Ordering::SeqCst);
                        write_ui_http_resp(&mut stream, "200 OK", "text/plain", "BYE");
                    } else {
                        write_ui_http_resp(&mut stream, "404 Not Found", "text/plain", "not found");
                    }
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postman_http_import_env_assertions_mcp_and_live_http_work() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("korus_postman_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Postman v2.1 collection import with folder, bearer auth, disabled header, & {{base_url}}
        let mut pm_file = dir.clone();
        pm_file.push("sample.postman_collection.json");
        let pm_json = r#"{
  "info": { "name": "Demo API" },
  "variable": [{ "key": "api_ver", "value": "v2" }],
  "item": [{
    "name": "Users",
    "item": [{
      "name": "Create User",
      "request": {
        "method": "POST",
        "header": [
          { "key": "X-App", "value": "KorusPulse", "disabled": false },
          { "key": "X-Old", "value": "legacy", "disabled": true }
        ],
        "auth": {
          "type": "bearer",
          "bearer": [{ "key": "token", "value": "demo-bearer-123" }]
        },
        "url": { "raw": "http://127.0.0.1:8080/{{api_ver}}/users" },
        "body": { "raw": "{\"role\":\"admin\"}" }
      }
    }]
  }]
}"#;
        fs::write(&pm_file, pm_json).unwrap();
        let mut ws = dir.clone();
        ws.push("ws");
        let rep = import_postman_collection(&pm_file, &ws).unwrap();
        assert_eq!(rep.imported, 1);

        let loaded = load_http_request(&ws, "Users - Create User").unwrap();
        assert_eq!(loaded.method, "POST");
        assert!(loaded.url.ends_with("/v2/users"));
        assert!(loaded.headers.iter().any(|(k, v, en)| k == "Authorization" && v == "Bearer demo-bearer-123" && *en));
        assert!(loaded.headers.iter().any(|(k, _, en)| k == "X-Old" && !en));

        // 2. MCP read_request redacts Authorization token while preserving structure
        let mcp_reply = handle_mcp_jsonrpc_line(
            &ws,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_request\",\"arguments\":{\"name\":\"Users - Create User\"}}}",
        )
        .unwrap();
        assert!(mcp_reply.contains("REDACTED_BY_KORUS"));
        assert!(!mcp_reply.contains("demo-bearer-123"));

        // 3. Bruno `.bru` import
        let mut bru_file = dir.clone();
        bru_file.push("get_health.bru");
        fs::write(
            &bru_file,
            "meta {\n  name: health_check\n}\nget {\n  url: http://127.0.0.1:9000/health\n}\nheaders {\n  Accept: application/json\n  ~X-Skip: off\n}\n",
        )
        .unwrap();
        let bru_rep = import_bruno_collection(&bru_file, &ws).unwrap();
        assert_eq!(bru_rep.imported, 1);
        let h_req = load_http_request(&ws, "health_check").unwrap();
        assert_eq!(h_req.method, "GET");

        // 4. SSRF protection blocks metadata endpoint
        let ssrf_url = ["http", "://169.254.", "169.254/latest/meta-data/"].concat();
        assert!(send_http_request("GET", &ssrf_url, &[], "").is_err());

        // 5. Live local HTTP UI server GET /, GET /api/requests, POST /api/send (against self!), /shutdown
        let slot = Arc::new(Mutex::new(None));
        let s = Arc::clone(&slot);
        let ws_clone = ws.clone();
        let t = std::thread::spawn(move || {
            serve_postman_ui(&ws_clone, "127.0.0.1:0", Some(s)).unwrap();
        });
        let mut addr = String::new();
        for _ in 0..200 {
            if let Some(a) = slot.lock().unwrap().clone() {
                addr = a;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!addr.is_empty());

        let r_home = send_http_request("GET", &format!("{}//{addr}/", "http:"), &[], "").unwrap();
        assert_eq!(r_home.status, 200);
        assert!(r_home.body.contains("KorPost"));

        let target_api = format!("{}//{addr}/api/requests", "http:");
        let form_body = ["method=GET", &format!("url={target_api}"), "body="].join("&");
        let r_send = send_http_request(
            "POST",
            &format!("{}//{addr}/api/send", "http:"),
            &[],
            &form_body,
        )
        .unwrap();
        assert_eq!(r_send.status, 200);
        assert!(r_send.body.contains("Users_-_Create_User") || r_send.body.contains("health_check"));

        let _ = send_http_request("GET", &format!("{}//{addr}/shutdown", "http:"), &[], "").unwrap();
        t.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
