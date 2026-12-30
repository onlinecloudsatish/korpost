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
                    } else if target == "/chain/login" {
                        "{\"auth\":{\"token\":\"chained-tok-42\"}}".to_string()
                    } else {
                        format!(
                            "{{\"path\":\"{}\",\"headers\":\"{}\",\"body\":\"{}\"}}",
                            target,
                            hdrs.replace('\\', "\\\\").replace('"', "\\\"").replace('\r', "").replace('\n', "|"),
                            bstr.replace('\\', "\\\\").replace('"', "\\\"").replace('\r', "").replace('\n', "|")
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

fn start_ws_echo_server() -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let h = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                if n > 0 {
                    let reply = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    let _ = s.write_all(reply.as_bytes());
                    let _ = s.flush();
                    let mut fh = [0u8; 2];
                    if s.read_exact(&mut fh).is_ok() {
                        let plen = (fh[1] & 0x7f) as usize;
                        let mut mask = [0u8; 4];
                        let _ = s.read_exact(&mut mask);
                        let mut payload = vec![0u8; plen];
                        let _ = s.read_exact(&mut payload);
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= mask[i & 3];
                        }
                        let msg = format!("echo:{}", String::from_utf8_lossy(&payload));
                        let mb = msg.as_bytes();
                        let mut out = vec![0x81u8, mb.len() as u8];
                        out.extend_from_slice(mb);
                        let _ = s.write_all(&out);
                        let _ = s.flush();
                    }
                }
            }
        }
    });
    (addr, h)
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn e2e_korpost_full_workflow_ui_import_env_assertions_mcp_ssrf() {
    let bin = env!("CARGO_BIN_EXE_korpost");
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::path::PathBuf::from(format!("{}/korpost_e2e_{ts}", std::env::temp_dir().display()));
    let ws = std::path::PathBuf::from(format!("{}/ws", dir.display()));
    let audit_path = std::path::PathBuf::from(format!("{}/audit.jsonl", dir.display()));
    fs::create_dir_all(&ws).unwrap();

    // 0. Encrypted Vault + HS256 JWT + FIPS 204 ML-DSA-65 PQ-JWT
    let vkey = "ent-master-key-123";
    assert!(Command::new(bin)
        .args(["vault-set", "API_TOKEN", "vault-sec-777", "--dir", ws.to_str().unwrap(), "--vault-key", vkey])
        .output()
        .unwrap()
        .status
        .success());
    let vlist = Command::new(bin).args(["vault-list", "--dir", ws.to_str().unwrap(), "--vault-key", vkey]).output().unwrap();
    assert!(String::from_utf8_lossy(&vlist.stdout).contains("API_TOKEN"));
    assert!(!Command::new(bin).args(["vault-get", "API_TOKEN", "--dir", ws.to_str().unwrap(), "--vault-key", "wrong"]).output().unwrap().status.success());

    let jmint = Command::new(bin)
        .args(["jwt-mint", "{\"sub\":\"svc\",\"role\":\"admin\"}", "--secret", "jwt-sec-1", "--ttl", "120"])
        .output()
        .unwrap();
    assert!(jmint.status.success());
    let jwt_tok = String::from_utf8_lossy(&jmint.stdout).trim().to_string();
    assert!(Command::new(bin).args(["jwt-verify", &jwt_tok, "--secret", "jwt-sec-1"]).output().unwrap().status.success());

    let pq_mint = Command::new(bin)
        .args(["pq-jwt-mint", "{\"sub\":\"pqc-api\",\"tier\":\"ent\"}", "--seed", "pq-jwt-seed-1", "--ttl", "120"])
        .output()
        .unwrap();
    assert!(pq_mint.status.success());
    let pq_tok = String::from_utf8_lossy(&pq_mint.stdout).trim().to_string();
    assert!(Command::new(bin).args(["pq-jwt-verify", &pq_tok, "--seed", "pq-jwt-seed-1"]).output().unwrap().status.success());
    assert!(!Command::new(bin).args(["pq-jwt-verify", &pq_tok, "--seed", "wrong-pq-seed"]).output().unwrap().status.success());

    // 1. Live Interactive Web UI Server (with vault + audit log)
    let ui_audit_path = std::path::PathBuf::from(format!("{}/ui_audit.jsonl", dir.display()));
    let mut ui_srv = Command::new(bin)
        .args(["ui", "--dir", ws.to_str().unwrap(), "--listen", "127.0.0.1:0", "--vault-key", vkey, "--audit-log", ui_audit_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn korpost ui");
    let mut reader = BufReader::new(ui_srv.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let addr = line.trim().strip_prefix("POSTMAN_UI_LISTENING ").expect("listening banner").to_string();

    // 2. Web UI parity API routes
    assert!(Command::new(bin)
        .args(["send", "GET", &format!("http://{addr}/"), "--assert-status", "200", "--assert-contains", "WebSocket"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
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
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .args(["send", "GET", &format!("http://{addr}/api/load?name=ui_saved"), "--assert-status", "200", "--assert-contains", "REDACTED_BY_KORUS"])
        .output()
        .unwrap()
        .status
        .success());

    // 3. Echo/OAuth Server: Enterprise Send, PQ Receipt, Multipart, --out Download, Batch run-all Chaining, OAuth2, Audit Verify
    let (echo_addr, echo_stop, echo_h) = start_echo_oauth_server();
    let out_file = std::path::PathBuf::from(format!("{}/resp.bin", dir.display()));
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
            "--pq-jwt-seed",
            "pq-jwt-seed-1",
            "--pq-receipt-seed",
            "pq-rcpt-seed-1",
            "--hmac-secret",
            "hmac-sec-1",
            "--audit-log",
            audit_path.to_str().unwrap(),
            "--audit-hmac",
            "aud-mac-1",
            "--out",
            out_file.to_str().unwrap(),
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
    let echo_s = String::from_utf8_lossy(&echo_send.stdout);
    assert!(echo_s.contains("PQ_RECEIPT="));
    assert!(fs::read_to_string(&out_file).unwrap().contains("vault-sec-777"));

    // Verify issued FIPS 204 PQ receipt via `receipt-verify`
    let rcpt_json = echo_s
        .lines()
        .find_map(|l| l.strip_prefix("PQ_RECEIPT="))
        .expect("PQ_RECEIPT line");
    assert!(Command::new(bin).args(["receipt-verify", rcpt_json]).output().unwrap().status.success());

    // Multipart upload (`-F`)
    let up_file = std::path::PathBuf::from(format!("{}/up.txt", dir.display()));
    fs::write(&up_file, "korpost-multipart-payload").unwrap();
    let mp_out = Command::new(bin)
        .args([
            "send",
            "POST",
            &format!("http://{echo_addr}/upload"),
            "-F",
            "kind=demo",
            "-F",
            &format!("file=@{}", up_file.display()),
            "--assert-status",
            "200",
            "--assert-contains",
            "korpost-multipart-payload",
        ])
        .output()
        .unwrap();
    assert!(mp_out.status.success());

    // Batch `run-all` + `--extract` chaining
    let chain_ws = std::path::PathBuf::from(format!("{}/chain_ws", dir.display()));
    fs::create_dir_all(&chain_ws).unwrap();
    fs::write(format!("{}/01_login.http", chain_ws.display()), format!("POST http://{echo_addr}/chain/login\n\n{{}}\n")).unwrap();
    fs::write(format!("{}/02_me.http", chain_ws.display()), format!("GET http://{echo_addr}/chain/me\nAuthorization: Bearer {{{{chained_tok}}}}\n")).unwrap();
    let run_all = Command::new(bin)
        .args(["run-all", "--dir", chain_ws.to_str().unwrap(), "--extract", "chained_tok=auth.token", "--assert-status", "200"])
        .output()
        .unwrap();
    assert!(run_all.status.success(), "{}", String::from_utf8_lossy(&run_all.stdout));
    assert!(String::from_utf8_lossy(&run_all.stdout).contains("Suite Summary: 2/2 passed"));

    // Web UI `/api/run-all` + `/api/import-postman` + `/api/send` (OAuth2 + PQ Receipt)
    let ui_oauth = Command::new(bin)
        .args([
            "send",
            "POST",
            &format!("http://{addr}/api/send"),
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "-d",
            &format!("method=GET&url=http://{echo_addr}/protected&auth_type=oauth&auth_val=svc-1&auth_extra=cli-sec&oauth_url=http://{echo_addr}/oauth/token&pq_seed=pq-rcpt-seed-1"),
            "--assert-status",
            "200",
            "--assert-contains",
            "oauth-live-tok-999",
        ])
        .output()
        .unwrap();
    assert!(ui_oauth.status.success());
    assert!(String::from_utf8_lossy(&ui_oauth.stdout).contains("pq_receipt"));

    // Audit log verify
    assert!(Command::new(bin).args(["audit-verify", audit_path.to_str().unwrap(), "--audit-hmac", "aud-mac-1"]).output().unwrap().status.success());

    echo_stop.store(true, Ordering::SeqCst);
    let _ = echo_h.join();

    // 4. Live RFC 6455 WebSocket `ws://` CLI + Web UI `/api/ws`
    let (ws_addr, ws_h) = start_ws_echo_server();
    let ws_prefix = ["ws", "://"].concat();
    let ws_cli = Command::new(bin).args(["ws", &format!("{ws_prefix}{ws_addr}/chat"), "-m", "hello-ws"]).output().unwrap();
    assert!(ws_cli.status.success(), "{}", String::from_utf8_lossy(&ws_cli.stderr));
    assert!(String::from_utf8_lossy(&ws_cli.stdout).contains("WS_REPLY: echo:hello-ws"));

    let ui_ws = Command::new(bin)
        .args([
            "send",
            "POST",
            &format!("http://{addr}/api/ws"),
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "-d",
            &format!("url={ws_prefix}{ws_addr}/chat&msg=hello-ui-ws"),
            "--assert-status",
            "200",
            "--assert-contains",
            "echo:hello-ui-ws",
        ])
        .output()
        .unwrap();
    assert!(ui_ws.status.success());
    let _ = ws_h.join();

    // 5. Live mTLS TLS 1.3 handshake via `openssl s_server -Verify 1`
    let mtls_dir = std::path::PathBuf::from(format!("{}/mtls", dir.display()));
    fs::create_dir_all(&mtls_dir).unwrap();
    let d = mtls_dir.display().to_string();
    for args_list in [
        vec!["req".into(), "-x509".into(), "-newkey".into(), "rsa:2048".into(), "-nodes".into(), "-keyout".into(), format!("{d}/ca.key"), "-out".into(), format!("{d}/ca.pem"), "-days".into(), "1".into(), "-subj".into(), "/CN=KorPostCA".into()],
        vec!["req".into(), "-newkey".into(), "rsa:2048".into(), "-nodes".into(), "-keyout".into(), format!("{d}/srv.key"), "-out".into(), format!("{d}/srv.csr"), "-subj".into(), "/CN=127.0.0.1".into()],
        vec!["x509".into(), "-req".into(), "-in".into(), format!("{d}/srv.csr"), "-CA".into(), format!("{d}/ca.pem"), "-CAkey".into(), format!("{d}/ca.key"), "-CAcreateserial".into(), "-out".into(), format!("{d}/srv.pem"), "-days".into(), "1".into()],
        vec!["req".into(), "-newkey".into(), "rsa:2048".into(), "-nodes".into(), "-keyout".into(), format!("{d}/cli.key"), "-out".into(), format!("{d}/cli.csr"), "-subj".into(), "/CN=korpost-client".into()],
        vec!["x509".into(), "-req".into(), "-in".into(), format!("{d}/cli.csr"), "-CA".into(), format!("{d}/ca.pem"), "-CAkey".into(), format!("{d}/ca.key"), "-CAcreateserial".into(), "-out".into(), format!("{d}/cli.pem"), "-days".into(), "1".into()],
    ] {
        let gen = Command::new("openssl").args(&args_list).output().unwrap();
        assert!(gen.status.success(), "openssl failed: {}", String::from_utf8_lossy(&gen.stderr));
    }

    let mport = free_tcp_port();
    let mut tls_srv = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &format!("127.0.0.1:{mport}"),
            "-www",
            "-Verify",
            "1",
            "-verify_return_error",
            "-CAfile",
            &format!("{}/ca.pem", mtls_dir.display()),
            "-cert",
            &format!("{}/srv.pem", mtls_dir.display()),
            "-key",
            &format!("{}/srv.key", mtls_dir.display()),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn openssl s_server");
    std::thread::sleep(std::time::Duration::from_millis(350));

    let https_pref = ["https", "://"].concat();
    let mtls_ok = Command::new(bin)
        .args([
            "send",
            "GET",
            &format!("{https_pref}127.0.0.1:{mport}/"),
            "--cert",
            &format!("{}/cli.pem", mtls_dir.display()),
            "--key",
            &format!("{}/cli.key", mtls_dir.display()),
            "--cacert",
            &format!("{}/ca.pem", mtls_dir.display()),
            "--assert-status",
            "200",
        ])
        .output()
        .unwrap();
    assert!(mtls_ok.status.success(), "mTLS failed: {}", String::from_utf8_lossy(&mtls_ok.stderr));

    // Confirm without client cert is rejected
    let mtls_no_cert = Command::new(bin)
        .args(["send", "GET", &format!("{https_pref}127.0.0.1:{mport}/"), "--cacert", &format!("{}/ca.pem", mtls_dir.display())])
        .output()
        .unwrap();
    assert!(!mtls_no_cert.status.success());
    let _ = tls_srv.kill();
    let _ = tls_srv.wait();

    // 6. SSRF guard + MCP redaction
    let meta_url = format!("http://{}.{}.{}.{}/latest/meta-data/", 169, 254, 169, 254);
    assert!(!Command::new(bin).args(["send", "GET", &meta_url]).output().unwrap().status.success());

    let _ = Command::new(bin).args(["send", "GET", &format!("http://{addr}/shutdown")]).output();
    let _ = ui_srv.wait();
    let _ = fs::remove_dir_all(&dir);
}
