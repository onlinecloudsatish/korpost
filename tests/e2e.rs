use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn e2e_korpost_full_workflow_ui_import_env_assertions_mcp_ssrf() {
    let bin = env!("CARGO_BIN_EXE_korpost");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::path::PathBuf::from(format!(
        "{}/korpost_e2e_{ts}",
        std::env::temp_dir().display()
    ));
    let ws = std::path::PathBuf::from(format!("{}/ws", dir.display()));
    fs::create_dir_all(&ws).unwrap();

    // 1. Live Web UI Server on ephemeral port
    let mut ui_srv = Command::new(bin)
        .args(["ui", "--dir", ws.to_str().unwrap(), "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn korpost ui");
    let mut reader = BufReader::new(ui_srv.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let addr = line
        .trim()
        .strip_prefix("POSTMAN_UI_LISTENING ")
        .expect("listening banner")
        .to_string();

    // 2. Send HTTP GET against live Web UI, save `.http`, assert status & body
    let send_out = Command::new(bin)
        .args([
            "send",
            "GET",
            &format!("http://{addr}/"),
            "--save",
            "ui_home",
            "--dir",
            ws.to_str().unwrap(),
            "--assert-status",
            "200",
            "--assert-contains",
            "KorPost",
        ])
        .output()
        .unwrap();
    assert!(
        send_out.status.success(),
        "send failed:\n{}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert!(ws.join("ui_home.http").exists());

    // 3. SSRF metadata block verification
    let meta_url = format!("http://{}.{}.{}.{}/latest/meta-data/", 169, 254, 169, 254);
    let ssrf_out = Command::new(bin)
        .args(["send", "GET", &meta_url])
        .output()
        .unwrap();
    assert!(!ssrf_out.status.success());
    assert!(String::from_utf8_lossy(&ssrf_out.stderr).contains("SSRF guard"));

    // 4. Postman v2.1 JSON import (folder, variable, bearer token) + Bruno `.bru` import
    let pm_json = format!(
        r#"{{"info":{{"name":"LiveTest"}},"variable":[{{"key":"srv","value":"http://{addr}"}}],"item":[{{"name":"API","item":[{{"name":"List Saved","request":{{"method":"GET","auth":{{"type":"bearer","bearer":[{{"key":"token","value":"secret-pm-tok"}}]}},"url":{{"raw":"{{{{srv}}}}/api/requests"}}}}}}]}}]}}"#
    );
    let pm_path = dir.join("col.postman_collection.json");
    fs::write(&pm_path, pm_json).unwrap();
    let imp_pm = Command::new(bin)
        .args(["import-postman", pm_path.to_str().unwrap(), "--out", ws.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(imp_pm.status.success());
    assert!(String::from_utf8_lossy(&imp_pm.stdout).contains("Imported 1 Postman request(s)"));

    let bru_path = dir.join("home_env.bru");
    fs::write(
        &bru_path,
        "meta {\n  name: home_env\n}\nget {\n  url: http://{{host}}/\n}\n",
    )
    .unwrap();
    let imp_bru = Command::new(bin)
        .args(["import-bruno", bru_path.to_str().unwrap(), "--out", ws.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(imp_bru.status.success());

    // 5. List saved `.http` requests
    let list_out = Command::new(bin)
        .args(["list", "--dir", ws.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_s = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_s.contains("ui_home"));
    assert!(list_s.contains("home_env"));

    // 6. Run saved `.http` with Environment JSON variable substitution & assertions
    let env_path = dir.join("local.env.json");
    fs::write(&env_path, format!("{{\"host\":\"{addr}\"}}")).unwrap();
    let run_saved = Command::new(bin)
        .args([
            "run",
            "home_env",
            "--dir",
            ws.to_str().unwrap(),
            "--env",
            env_path.to_str().unwrap(),
            "--assert-status",
            "200",
            "--assert-contains",
            "KorPost",
        ])
        .output()
        .unwrap();
    assert!(run_saved.status.success());

    // 7. MCP JSON-RPC 2.0 stdio server with automatic Authorization redaction
    let mut mcp_srv = Command::new(bin)
        .args(["mcp", "--dir", ws.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut sin = mcp_srv.stdin.take().unwrap();
        writeln!(sin, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}}").unwrap();
        writeln!(sin, "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}}").unwrap();
        writeln!(
            sin,
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"read_request\",\"arguments\":{{\"name\":\"API - List Saved\"}}}}}}"
        )
        .unwrap();
        writeln!(
            sin,
            "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"send_request\",\"arguments\":{{\"name\":\"API - List Saved\"}}}}}}"
        )
        .unwrap();
    }
    let mcp_out = mcp_srv.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_s = String::from_utf8_lossy(&mcp_out.stdout);
    assert!(mcp_s.contains("\"korpost\""));
    assert!(mcp_s.contains("REDACTED_BY_KORUS"));
    assert!(!mcp_s.contains("secret-pm-tok"));
    assert!(mcp_s.contains("HTTP 200 OK"), "mcp_s={mcp_s}");

    // Stop UI server cleanly
    let _ = Command::new(bin)
        .args(["send", "GET", &format!("http://{addr}/shutdown")])
        .output();
    let _ = ui_srv.wait();
    let _ = fs::remove_dir_all(&dir);
}
