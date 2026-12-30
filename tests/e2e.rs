use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn start_echo_oauth_server() -> (String, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    let handle = std::thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let mut reader = BufReader::new(s.try_clone().unwrap());
                    let mut req_line = String::new();
                    let _ = reader.read_line(&mut req_line);
                    let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let mut hdrs = String::new();
                    let mut clen = 0usize;
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).is_err() || h.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                clen = v.trim().parse().unwrap_or(0);
                            }
                        }
                        hdrs.push_str(&h);
                    }
                    let mut b = vec![0u8; clen];
                    if clen > 0 {
                        let _ = reader.read_exact(&mut b);
                    }
                    let bstr = String::from_utf8_lossy(&b).to_string();
                    let resp_body = if target == "/oauth/token" {
                        if bstr.contains("grant_type=client_credentials") && bstr.contains("client_id=svc-1") {
                            "{\"access_token\":\"oauth-live-tok-999\",\"token_type\":\"Bearer\"}".to_string()
                        } else {
                            "{\"error\":\"invalid_client\"}".to_string()
                        }
                    } else {
                        format!(
                            "{{\"path\":\"{}\",\"headers\":\"{}\",\"body\":\"{}\"}}",
                            target,
                            hdrs.replace('\\', "\\\\").replace('"', "\\\"").replace('\r', "").replace('\n', "|"),
                            bstr.replace('"', "\\\"")
                        )
                    };
                    let raw = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(raw.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

#[test]
fn e2e_korpost_full_workflow_ui_import_env_assertions_mcp_ssrf() {
    let bin = env!("CARGO_BIN_EXE_korpost");
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::path::PathBuf::from(format!("{}/korpost_e2e_{ts}", std::env::temp_dir().display()));
    let ws = std::path::PathBuf::from(format!("{}/ws", dir.display()));
    let audit_path = std::path::PathBuf::from(format!("{}/audit.jsonl", dir.display()));
    fs::create_dir_all(&ws).unwrap();

    // 0. Encrypted Vault (`vault-set`, `vault-list`, `vault-get`) + JWT CLI (`jwt-mint`, `jwt-decode`, `jwt-verify`)
    let vkey = "ent-master-key-123";
    assert!(Command::new(bin)
        .args(["vault-set", "API_TOKEN", "vault-sec-777", "--dir", ws.to_str().unwrap(), "--vault-key", vkey])
        .output()
        .unwrap()
        .status
        .success());
    let vlist = Command::new(bin)
        .args(["vault-list", "--dir", ws.to_str().unwrap(), "--vault-key", vkey])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&vlist.stdout).contains("API_TOKEN"));
    let vbad = Command::new(bin)
        .args(["vault-get", "API_TOKEN", "--dir", ws.to_str().unwrap(), "--vault-key", "wrong"])
        .output()
        .unwrap();
    assert!(!vbad.status.success());

    let jmint = Command::new(bin)
        .args(["jwt-mint", "{\"sub\":\"svc\",\"role\":\"admin\"}", "--secret", "jwt-sec-1", "--ttl", "120"])
        .output()
        .unwrap();
    assert!(jmint.status.success());
    let jwt_tok = String::from_utf8_lossy(&jmint.stdout).trim().to_string();
    assert!(Command::new(bin).args(["jwt-verify", &jwt_tok, "--secret", "jwt-sec-1"]).output().unwrap().status.success());
    assert!(!Command::new(bin).args(["jwt-verify", &jwt_tok, "--secret", "bad-sec"]).output().unwrap().status.success());

    // 1. Live Interactive Web UI Server (with vault + audit log enabled)
    let mut ui_srv = Command::new(bin)
        .args([
            "ui",
            "--dir",
            ws.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--vault-key",
            vkey,
            "--audit-log",
            audit_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn korpost ui");
    let mut reader = BufReader::new(ui_srv.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let addr = line.trim().strip_prefix("POSTMAN_UI_LISTENING ").expect("listening banner").to_string();

    // 2. Verify Interactive UI HTML & Web UI API endpoints (`/api/save`, `/api/load`, `/api/vault-keys`, `/api/jwt-decode`, `/api/send`)
    let ui_home = Command::new(bin)
        .args(["send", "GET", &format!("http://{addr}/"), "--assert-status", "200", "--assert-contains", "JWT Inspector"])
        .output()
        .unwrap();
    assert!(ui_home.status.success());

    let save_ui = Command::new(bin)
        .args([
            "send",
            "POST",
            &format!("http://{addr}/api/save"),
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "-d",
            &format!("name=ui_saved&method=GET&url=http://{addr}/api/vault-keys&headers=Authorization%3A+Bearer+ui-secret&body="),
            "--assert-status",
            "200",
        ])
        .output()
        .unwrap();
    assert!(save_ui.status.success());

    let load_ui = Command::new(bin)
        .args(["send", "GET", &format!("http://{addr}/api/load?name=ui_saved"), "--assert-status", "200", "--assert-contains", "REDACTED_BY_KORUS"])
        .output()
        .unwrap();
    assert!(load_ui.status.success());

    let vkeys_ui = Command::new(bin)
        .args(["send", "GET", &format!("http://{addr}/api/vault-keys"), "--assert-status", "200", "--assert-contains", "API_TOKEN"])
        .output()
        .unwrap();
    assert!(vkeys_ui.status.success());

    let jdec_ui = Command::new(bin)
        .args([
            "send",
            "POST",
            &format!("http://{addr}/api/jwt-decode"),
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "-d",
            &format!("token={jwt_tok}"),
            "--assert-status",
            "200",
            "--assert-contains",
            "admin",
        ])
        .output()
        .unwrap();
    assert!(jdec_ui.status.success());

    // 3. Enterprise Echo/OAuth Server checks: Basic, JWT, HMAC, OAuth2 client_credentials, Vault substitution & Audit Log
    let (echo_addr, echo_stop, echo_h) = start_echo_oauth_server();
    let echo_send = Command::new(bin)
        .args([
            "send",
            "POST",
            &format!("http://{echo_addr}/ent"),
            "--dir",
            ws.to_str().unwrap(),
            "--vault-key",
            vkey,
            "-H",
            "X-Vault: {{vault:API_TOKEN}}",
            "--jwt-secret",
            "jwt-sec-1",
            "--hmac-secret",
            "hmac-sec-1",
            "--audit-log",
            audit_path.to_str().unwrap(),
            "--audit-hmac",
            "aud-mac-1",
            "-d",
            "{\"ok\":true}",
            "--assert-status",
            "200",
            "--assert-contains",
            "vault-sec-777",
        ])
        .output()
        .unwrap();
    assert!(echo_send.status.success(), "{}", String::from_utf8_lossy(&echo_send.stderr));
    let echo_out_s = String::from_utf8_lossy(&echo_send.stdout);
    assert!(echo_out_s.contains("Authorization: Bearer "));
    assert!(echo_out_s.contains("X-Signature-256: sha256="));

    // OAuth2 Client Credentials auto-token fetch
    let oauth_send = Command::new(bin)
        .args([
            "send",
            "GET",
            &format!("http://{echo_addr}/protected"),
            "--oauth-token-url",
            &format!("http://{echo_addr}/oauth/token"),
            "--client-id",
            "svc-1",
            "--client-secret",
            "cli-sec",
            "--assert-status",
            "200",
            "--assert-contains",
            "oauth-live-tok-999",
        ])
        .output()
        .unwrap();
    assert!(oauth_send.status.success());

    // Audit chain verification
    let aud_ok = Command::new(bin)
        .args(["audit-verify", audit_path.to_str().unwrap(), "--audit-hmac", "aud-mac-1"])
        .output()
        .unwrap();
    assert!(aud_ok.status.success(), "{}", String::from_utf8_lossy(&aud_ok.stderr));

    echo_stop.store(true, Ordering::SeqCst);
    let _ = echo_h.join();

    // 4. SSRF metadata block
    let meta_url = format!("http://{}.{}.{}.{}/latest/meta-data/", 169, 254, 169, 254);
    let ssrf_out = Command::new(bin).args(["send", "GET", &meta_url]).output().unwrap();
    assert!(!ssrf_out.status.success());
    assert!(String::from_utf8_lossy(&ssrf_out.stderr).contains("SSRF guard"));

    // 5. Postman v2.1 & Bruno `.bru` import + MCP JSON-RPC 2.0 server redaction
    let pm_json = format!(
        r#"{{"info":{{"name":"LiveTest"}},"variable":[{{"key":"srv","value":"http://{addr}"}}],"item":[{{"name":"API","item":[{{"name":"List Saved","request":{{"method":"GET","auth":{{"type":"bearer","bearer":[{{"key":"token","value":"secret-pm-tok"}}]}},"url":{{"raw":"{{{{srv}}}}/api/requests"}}}}}}]}}]}}"#
    );
    let pm_path = std::path::PathBuf::from(format!("{}/col.postman_collection.json", dir.display()));
    fs::write(&pm_path, pm_json).unwrap();
    assert!(Command::new(bin)
        .args(["import-postman", pm_path.to_str().unwrap(), "--out", ws.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());

    let mut mcp_srv = Command::new(bin)
        .args(["mcp", "--dir", ws.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut sin = mcp_srv.stdin.take().unwrap();
        writeln!(sin, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}}").unwrap();
        writeln!(sin, "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"read_request\",\"arguments\":{{\"name\":\"API - List Saved\"}}}}}}").unwrap();
        writeln!(sin, "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"send_request\",\"arguments\":{{\"name\":\"API - List Saved\"}}}}}}").unwrap();
    }
    let mcp_out = mcp_srv.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_s = String::from_utf8_lossy(&mcp_out.stdout);
    assert!(mcp_s.contains("\"korpost\""));
    assert!(mcp_s.contains("REDACTED_BY_KORUS"));
    assert!(!mcp_s.contains("secret-pm-tok"));
    assert!(mcp_s.contains("HTTP 200 OK"), "mcp_s={mcp_s}");

    let _ = Command::new(bin).args(["send", "GET", &format!("http://{addr}/shutdown")]).output();
    let _ = ui_srv.wait();
    let _ = fs::remove_dir_all(&dir);
}
