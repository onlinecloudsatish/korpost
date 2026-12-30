mod engine;
mod pqc;
mod security;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn print_help() {
    println!(
        "korpost {} — Enterprise PQC API Client (Postman & Transfuse Alternative)

USAGE:
  korpost <COMMAND> [ARGS]

COMMANDS:
  send <METHOD> <URL> [-H K:V] [-d BODY] [-F K=V] [--out FILE] [--env FILE.json] [--save NAME] [--dir WS]
       [--basic USER:PASS] [--jwt-secret SEC] [--jwt-claims JSON] [--jwt-ttl SECS]
       [--pq-jwt-seed SEED] [--pq-receipt-seed SEED]
       [--oauth-token-url URL --client-id ID --client-secret SEC] [--scope S]
       [--hmac-secret SEC] [--hmac-header X-Signature-256]
       [--cert PEM --key PEM --cacert CA] [--vault-key KEY] [--audit-log FILE] [--audit-hmac KEY]
       [--assert-status CODE] [--assert-contains STR]
  run <NAME> [--dir WS] [--env FILE.json] [AUTH_FLAGS] [--out FILE] [--assert-status CODE] [--assert-contains STR]
  run-all [--dir WS] [--prefix P] [--env FILE.json] [--vault-key KEY] [--extract VAR=JSON_PATH] [--cert PEM --key PEM --cacert CA] [--assert-status CODE] [--assert-contains STR]
  ws <WS_URL> [-m MSG] [-H K:V]
  list [--dir WS]
  import-postman <FILE.json> [--out WS]
  import-bruno <PATH> [--out WS]
  jwt-mint <CLAIMS_JSON> --secret SEC [--ttl SECS]
  jwt-decode <TOKEN>
  jwt-verify <TOKEN> --secret SEC
  pq-jwt-mint <CLAIMS_JSON> --seed SEED [--ttl SECS]
  pq-jwt-verify <TOKEN> (--seed SEED | --pk-hex HEX)
  receipt-verify <RECEIPT_JSON>
  oauth-token <TOKEN_URL> --client-id ID --client-secret SEC [--scope S] [--cert PEM --key PEM --cacert CA]
  vault-set <KEY> <VALUE> [--dir WS] [--vault-key KEY]
  vault-get <KEY> [--dir WS] [--vault-key KEY]
  vault-list [--dir WS] [--vault-key KEY]
  audit-verify <FILE> [--audit-hmac KEY]
  mcp [--dir WS]
  ui [--dir WS] [--listen 127.0.0.1:7878] [--vault-key KEY] [--audit-log FILE]
  --version | -V | help",
        env!("CARGO_PKG_VERSION")
    );
}

#[derive(Default)]
struct AuthOpts {
    basic: Option<String>,
    jwt_secret: Option<String>,
    jwt_claims: String,
    jwt_ttl: u64,
    pq_jwt_seed: Option<String>,
    pq_receipt_seed: Option<String>,
    oauth_url: Option<String>,
    client_id: String,
    client_secret: String,
    scope: String,
    hmac_secret: Option<String>,
    hmac_header: String,
    tls: engine::TlsClientCert,
    vault_key: Option<String>,
    audit_log: Option<String>,
    audit_hmac: Option<String>,
    out_file: Option<String>,
}

fn effective_vault_key(explicit: &Option<String>) -> String {
    explicit
        .clone()
        .or_else(|| std::env::var("KORPOST_VAULT_KEY").ok())
        .unwrap_or_default()
}

fn apply_enterprise_auth(
    method: &str,
    url: &str,
    body: &str,
    headers: &mut Vec<(String, String, bool)>,
    opts: &AuthOpts,
) -> Result<(), String> {
    if let Some(ref b) = opts.basic {
        headers.push(("Authorization".into(), security::basic_auth_header(b), true));
    }
    if let Some(ref sec) = opts.jwt_secret {
        let claims = if opts.jwt_claims.trim().is_empty() {
            "{\"sub\":\"korpost-client\"}"
        } else {
            &opts.jwt_claims
        };
        let ttl = if opts.jwt_ttl == 0 { 3600 } else { opts.jwt_ttl };
        let tok = security::jwt_mint(claims, sec, ttl)?;
        headers.push(("Authorization".into(), format!("Bearer {tok}"), true));
    }
    if let Some(ref pseed) = opts.pq_jwt_seed {
        let claims = if opts.jwt_claims.trim().is_empty() {
            "{\"sub\":\"korpost-pqc\"}"
        } else {
            &opts.jwt_claims
        };
        let ttl = if opts.jwt_ttl == 0 { 3600 } else { opts.jwt_ttl };
        let tok = pqc::pq_jwt_mint(claims, pseed, ttl)?;
        headers.push(("Authorization".into(), format!("Bearer {tok}"), true));
    }
    if let Some(ref token_url) = opts.oauth_url {
        let tok = engine::fetch_oauth2_client_credentials(
            token_url,
            &opts.client_id,
            &opts.client_secret,
            &opts.scope,
            Some(&opts.tls),
        )?;
        headers.push(("Authorization".into(), format!("Bearer {tok}"), true));
    }
    if let Some(ref hsec) = opts.hmac_secret {
        let (ts, sig) = security::sign_hmac_request(method, url, body, hsec);
        let hname = if opts.hmac_header.trim().is_empty() {
            "X-Signature-256".to_string()
        } else {
            opts.hmac_header.clone()
        };
        headers.push(("X-Timestamp".into(), ts, true));
        headers.push((hname, sig, true));
    }
    Ok(())
}

fn parse_auth_flag(args: &[String], i: &mut usize, opts: &mut AuthOpts) -> bool {
    match args[*i].as_str() {
        "--basic" if *i + 1 < args.len() => {
            opts.basic = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--jwt-secret" if *i + 1 < args.len() => {
            opts.jwt_secret = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--jwt-claims" if *i + 1 < args.len() => {
            opts.jwt_claims = args[*i + 1].clone();
            *i += 2;
            true
        }
        "--jwt-ttl" if *i + 1 < args.len() => {
            opts.jwt_ttl = args[*i + 1].parse().unwrap_or(3600);
            *i += 2;
            true
        }
        "--pq-jwt-seed" if *i + 1 < args.len() => {
            opts.pq_jwt_seed = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--pq-receipt-seed" if *i + 1 < args.len() => {
            opts.pq_receipt_seed = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--oauth-token-url" if *i + 1 < args.len() => {
            opts.oauth_url = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--client-id" if *i + 1 < args.len() => {
            opts.client_id = args[*i + 1].clone();
            *i += 2;
            true
        }
        "--client-secret" if *i + 1 < args.len() => {
            opts.client_secret = args[*i + 1].clone();
            *i += 2;
            true
        }
        "--scope" if *i + 1 < args.len() => {
            opts.scope = args[*i + 1].clone();
            *i += 2;
            true
        }
        "--hmac-secret" if *i + 1 < args.len() => {
            opts.hmac_secret = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--hmac-header" if *i + 1 < args.len() => {
            opts.hmac_header = args[*i + 1].clone();
            *i += 2;
            true
        }
        "--cert" if *i + 1 < args.len() => {
            opts.tls.cert_path = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--key" if *i + 1 < args.len() => {
            opts.tls.key_path = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--cacert" if *i + 1 < args.len() => {
            opts.tls.ca_path = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--vault-key" if *i + 1 < args.len() => {
            opts.vault_key = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--audit-log" if *i + 1 < args.len() => {
            opts.audit_log = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--audit-hmac" if *i + 1 < args.len() => {
            opts.audit_hmac = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        "--out" if *i + 1 < args.len() => {
            opts.out_file = Some(args[*i + 1].clone());
            *i += 2;
            true
        }
        _ => false,
    }
}

fn execute_and_report(
    method: &str,
    url: &str,
    headers: &[(String, String, bool)],
    body: &str,
    opts: &AuthOpts,
    exp_status: Option<u16>,
    exp_sub: &str,
) -> i32 {
    let has_tls = opts.tls.cert_path.is_some() || opts.tls.key_path.is_some() || opts.tls.ca_path.is_some();
    let tls_arg = if has_tls { Some(&opts.tls) } else { None };
    match engine::send_http_request_with_tls(method, url, headers, body, tls_arg) {
        Ok(resp) => {
            if let Some(ref outp) = opts.out_file {
                if let Err(e) = fs::write(outp, &resp.raw_bytes) {
                    eprintln!("failed writing `--out {outp}`: {e}");
                    return 1;
                }
            }
            if let Some(ref alog) = opts.audit_log {
                if let Err(e) = security::append_audit_entry(
                    Path::new(alog),
                    method,
                    url,
                    resp.status,
                    resp.elapsed_ms,
                    resp.size_bytes,
                    opts.audit_hmac.as_deref(),
                ) {
                    eprintln!("audit log error: {e}");
                    return 1;
                }
            }
            println!(
                "HTTP {} {} | {} ms | {} bytes\n{}",
                resp.status, resp.status_text, resp.elapsed_ms, resp.size_bytes, resp.pretty_body
            );
            if let Some(ref pseed) = opts.pq_receipt_seed {
                match pqc::pq_receipt_issue(pseed, method, url, resp.status, &resp.body) {
                    Ok(r) => println!("PQ_RECEIPT={r}"),
                    Err(e) => {
                        eprintln!("pq receipt error: {e}");
                        return 1;
                    }
                }
            }
            if let Some(code) = exp_status {
                if let Err(e) = engine::assert_response(&resp, code, exp_sub) {
                    eprintln!("{e}");
                    return 2;
                }
            } else if !exp_sub.is_empty() {
                if let Err(e) = engine::assert_response(&resp, 0, exp_sub) {
                    eprintln!("{e}");
                    return 2;
                }
            }
            0
        }
        Err(e) => {
            eprintln!("request error: {e}");
            1
        }
    }
}

fn run_cli(args: &[String]) -> i32 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("help");
    match sub {
        "send" => {
            if args.len() < 3 {
                eprintln!("usage: korpost send <METHOD> <URL> [FLAGS]");
                return 1;
            }
            let method = args[1].clone();
            let mut url = args[2].clone();
            let mut headers: Vec<(String, String, bool)> = Vec::new();
            let mut body = String::new();
            let mut form_fields: Vec<(String, String)> = Vec::new();
            let mut env_file: Option<String> = None;
            let mut save_name: Option<String> = None;
            let mut ws_dir = ".korpost".to_string();
            let mut exp_status: Option<u16> = None;
            let mut exp_sub = String::new();
            let mut opts = AuthOpts::default();

            let mut i = 3;
            while i < args.len() {
                if parse_auth_flag(args, &mut i, &mut opts) {
                    continue;
                }
                match args[i].as_str() {
                    "-H" | "--header" if i + 1 < args.len() => {
                        if let Some((k, v)) = args[i + 1].split_once(':') {
                            headers.push((k.trim().to_string(), v.trim().to_string(), true));
                        }
                        i += 2;
                    }
                    "-d" | "--data" | "--body" if i + 1 < args.len() => {
                        body = args[i + 1].clone();
                        i += 2;
                    }
                    "-F" | "--form" if i + 1 < args.len() => {
                        if let Some((k, v)) = args[i + 1].split_once('=') {
                            form_fields.push((k.trim().to_string(), v.to_string()));
                        }
                        i += 2;
                    }
                    "--env" if i + 1 < args.len() => {
                        env_file = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--save" if i + 1 < args.len() => {
                        save_name = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--dir" if i + 1 < args.len() => {
                        ws_dir = args[i + 1].clone();
                        i += 2;
                    }
                    "--assert-status" if i + 1 < args.len() => {
                        exp_status = args[i + 1].parse().ok();
                        i += 2;
                    }
                    "--assert-contains" if i + 1 < args.len() => {
                        exp_sub = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown `korpost send` flag `{other}`");
                        return 1;
                    }
                }
            }
            let env_map = if let Some(ref ef) = env_file {
                fs::read_to_string(ef).map(|r| engine::parse_env_json(&r)).unwrap_or_default()
            } else {
                BTreeMap::new()
            };
            let vkey = effective_vault_key(&opts.vault_key);
            let vmap = if vkey.is_empty() {
                BTreeMap::new()
            } else {
                match security::vault_load_map(Path::new(&ws_dir), &vkey) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("vault error: {e}");
                        return 1;
                    }
                }
            };
            url = engine::resolve_env_vars_full(&url, &env_map, &vmap);
            body = engine::resolve_env_vars_full(&body, &env_map, &vmap);
            for (_, v, _) in &mut headers {
                *v = engine::resolve_env_vars_full(v, &env_map, &vmap);
            }
            if !form_fields.is_empty() {
                match engine::build_multipart_body(&form_fields) {
                    Ok((ct, mbody)) => {
                        headers.push(("Content-Type".into(), ct, true));
                        body = mbody;
                    }
                    Err(e) => {
                        eprintln!("multipart error: {e}");
                        return 1;
                    }
                }
            }
            if let Some(ref sname) = save_name {
                let saved = engine::SavedHttpRequest {
                    name: sname.clone(),
                    method: method.clone(),
                    url: url.clone(),
                    headers: headers.clone(),
                    body: body.clone(),
                };
                if let Err(e) = engine::save_http_request(Path::new(&ws_dir), &saved) {
                    eprintln!("save error: {e}");
                    return 1;
                }
            }
            if let Err(e) = apply_enterprise_auth(&method, &url, &body, &mut headers, &opts) {
                eprintln!("auth error: {e}");
                return 1;
            }
            execute_and_report(&method, &url, &headers, &body, &opts, exp_status, &exp_sub)
        }
        "run" => {
            if args.len() < 2 {
                eprintln!("usage: korpost run <NAME> [FLAGS]");
                return 1;
            }
            let name = &args[1];
            let mut ws_dir = ".korpost".to_string();
            let mut env_file: Option<String> = None;
            let mut exp_status: Option<u16> = None;
            let mut exp_sub = String::new();
            let mut opts = AuthOpts::default();
            let mut i = 2;
            while i < args.len() {
                if parse_auth_flag(args, &mut i, &mut opts) {
                    continue;
                }
                match args[i].as_str() {
                    "--dir" if i + 1 < args.len() => {
                        ws_dir = args[i + 1].clone();
                        i += 2;
                    }
                    "--env" if i + 1 < args.len() => {
                        env_file = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--assert-status" if i + 1 < args.len() => {
                        exp_status = args[i + 1].parse().ok();
                        i += 2;
                    }
                    "--assert-contains" if i + 1 < args.len() => {
                        exp_sub = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown `korpost run` flag `{other}`");
                        return 1;
                    }
                }
            }
            let mut req = match engine::load_http_request(Path::new(&ws_dir), name) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let env_map = if let Some(ref ef) = env_file {
                fs::read_to_string(ef).map(|r| engine::parse_env_json(&r)).unwrap_or_default()
            } else {
                BTreeMap::new()
            };
            let vkey = effective_vault_key(&opts.vault_key);
            let vmap = if vkey.is_empty() {
                BTreeMap::new()
            } else {
                match security::vault_load_map(Path::new(&ws_dir), &vkey) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("vault error: {e}");
                        return 1;
                    }
                }
            };
            req.url = engine::resolve_env_vars_full(&req.url, &env_map, &vmap);
            req.body = engine::resolve_env_vars_full(&req.body, &env_map, &vmap);
            for (_, v, _) in &mut req.headers {
                *v = engine::resolve_env_vars_full(v, &env_map, &vmap);
            }
            if let Err(e) = apply_enterprise_auth(&req.method, &req.url, &req.body, &mut req.headers, &opts) {
                eprintln!("auth error: {e}");
                return 1;
            }
            execute_and_report(&req.method, &req.url, &req.headers, &req.body, &opts, exp_status, &exp_sub)
        }
        "run-all" => {
            let mut ws_dir = ".korpost".to_string();
            let mut prefix = String::new();
            let mut env_file: Option<String> = None;
            let mut exp_status: Option<u16> = None;
            let mut exp_sub = String::new();
            let mut extract_rules: Vec<(String, String)> = Vec::new();
            let mut opts = AuthOpts::default();
            let mut i = 1;
            while i < args.len() {
                if parse_auth_flag(args, &mut i, &mut opts) {
                    continue;
                }
                match args[i].as_str() {
                    "--dir" if i + 1 < args.len() => { ws_dir = args[i + 1].clone(); i += 2; }
                    "--prefix" if i + 1 < args.len() => { prefix = args[i + 1].clone(); i += 2; }
                    "--env" if i + 1 < args.len() => { env_file = Some(args[i + 1].clone()); i += 2; }
                    "--extract" if i + 1 < args.len() => {
                        if let Some((var, path)) = args[i + 1].split_once('=') {
                            extract_rules.push((var.trim().to_string(), path.trim().to_string()));
                        }
                        i += 2;
                    }
                    "--assert-status" if i + 1 < args.len() => { exp_status = args[i + 1].parse().ok(); i += 2; }
                    "--assert-contains" if i + 1 < args.len() => { exp_sub = args[i + 1].clone(); i += 2; }
                    other => { eprintln!("unknown `run-all` flag `{other}`"); return 1; }
                }
            }
            let mut env_map = if let Some(ref ef) = env_file {
                fs::read_to_string(ef).map(|r| engine::parse_env_json(&r)).unwrap_or_default()
            } else {
                BTreeMap::new()
            };
            let vkey = effective_vault_key(&opts.vault_key);
            let vmap = if vkey.is_empty() {
                BTreeMap::new()
            } else {
                security::vault_load_map(Path::new(&ws_dir), &vkey).unwrap_or_default()
            };
            let has_tls = opts.tls.cert_path.is_some() || opts.tls.key_path.is_some() || opts.tls.ca_path.is_some();
            let tls_arg = if has_tls { Some(&opts.tls) } else { None };
            match engine::run_all_requests(
                Path::new(&ws_dir),
                &prefix,
                &mut env_map,
                &vmap,
                &extract_rules,
                exp_status,
                &exp_sub,
                tls_arg,
            ) {
                Ok(entries) => {
                    let mut failed = 0usize;
                    for e in &entries {
                        if !e.ok {
                            failed += 1;
                        }
                        println!(
                            "{} | {} | {} ms | {}",
                            if e.ok { "PASS" } else { "FAIL" },
                            e.name,
                            e.ms,
                            e.detail
                        );
                    }
                    println!("Suite Summary: {}/{} passed", entries.len() - failed, entries.len());
                    if failed == 0 { 0 } else { 2 }
                }
                Err(e) => {
                    eprintln!("run-all error: {e}");
                    1
                }
            }
        }
        "ws" => {
            if args.len() < 2 {
                eprintln!("usage: korpost ws <WS_URL> [-m MSG] [-H K:V]");
                return 1;
            }
            let url = &args[1];
            let mut msg = "ping".to_string();
            let mut headers = Vec::new();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "-m" | "--message" if i + 1 < args.len() => { msg = args[i + 1].clone(); i += 2; }
                    "-H" | "--header" if i + 1 < args.len() => {
                        if let Some((k, v)) = args[i + 1].split_once(':') {
                            headers.push((k.trim().to_string(), v.trim().to_string(), true));
                        }
                        i += 2;
                    }
                    other => { eprintln!("unknown `ws` flag `{other}`"); return 1; }
                }
            }
            match engine::ws_send_and_recv(url, &msg, &headers) {
                Ok(reply) => {
                    println!("WS_REPLY: {reply}");
                    0
                }
                Err(e) => {
                    eprintln!("ws error: {e}");
                    1
                }
            }
        }
        "list" => {
            let mut ws_dir = ".korpost".to_string();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--dir" && i + 1 < args.len() {
                    ws_dir = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match engine::list_http_requests(Path::new(&ws_dir)) {
                Ok(list) => {
                    for r in list {
                        println!("{} | {} {}", r.name, r.method, r.url);
                    }
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "import-postman" => {
            if args.len() < 2 {
                eprintln!("usage: korpost import-postman <FILE.json> [--out WS]");
                return 1;
            }
            let src = &args[1];
            let mut out_dir = ".korpost".to_string();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--out" && i + 1 < args.len() {
                    out_dir = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match engine::import_postman_collection(Path::new(src), Path::new(&out_dir)) {
                Ok(rep) => {
                    println!("Imported {} Postman request(s) into `{out_dir}`", rep.imported);
                    0
                }
                Err(e) => {
                    eprintln!("import-postman failed: {e}");
                    1
                }
            }
        }
        "import-bruno" => {
            if args.len() < 2 {
                eprintln!("usage: korpost import-bruno <PATH> [--out WS]");
                return 1;
            }
            let src = &args[1];
            let mut out_dir = ".korpost".to_string();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--out" && i + 1 < args.len() {
                    out_dir = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match engine::import_bruno_collection(Path::new(src), Path::new(&out_dir)) {
                Ok(rep) => {
                    println!("Imported {} Bruno request(s) into `{out_dir}`", rep.imported);
                    0
                }
                Err(e) => {
                    eprintln!("import-bruno failed: {e}");
                    1
                }
            }
        }
        "jwt-mint" => {
            if args.len() < 2 {
                eprintln!("usage: korpost jwt-mint <CLAIMS_JSON> --secret SEC [--ttl SECS]");
                return 1;
            }
            let claims = &args[1];
            let mut secret = String::new();
            let mut ttl = 3600u64;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--secret" if i + 1 < args.len() => { secret = args[i + 1].clone(); i += 2; }
                    "--ttl" if i + 1 < args.len() => { ttl = args[i + 1].parse().unwrap_or(3600); i += 2; }
                    other => { eprintln!("unknown flag `{other}`"); return 1; }
                }
            }
            if secret.is_empty() {
                eprintln!("--secret is required");
                return 1;
            }
            match security::jwt_mint(claims, &secret, ttl) {
                Ok(t) => { println!("{t}"); 0 }
                Err(e) => { eprintln!("jwt-mint failed: {e}"); 1 }
            }
        }
        "jwt-decode" => {
            if args.len() < 2 {
                eprintln!("usage: korpost jwt-decode <TOKEN>");
                return 1;
            }
            match security::jwt_decode(&args[1]) {
                Ok(d) => {
                    println!("HEADER:\n{}\nPAYLOAD:\n{}", engine::pretty_json(&d.header_json), engine::pretty_json(&d.payload_json));
                    0
                }
                Err(e) => { eprintln!("jwt-decode failed: {e}"); 1 }
            }
        }
        "jwt-verify" => {
            if args.len() < 2 {
                eprintln!("usage: korpost jwt-verify <TOKEN> --secret SEC");
                return 1;
            }
            let tok = &args[1];
            let mut secret = String::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--secret" && i + 1 < args.len() {
                    secret = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match security::jwt_verify(tok, &secret, security::now_unix_secs()) {
                Ok(d) => {
                    println!("VALID JWT HS256\n{}", engine::pretty_json(&d.payload_json));
                    0
                }
                Err(e) => { eprintln!("jwt-verify failed: {e}"); 2 }
            }
        }
        "pq-jwt-mint" => {
            if args.len() < 2 {
                eprintln!("usage: korpost pq-jwt-mint <CLAIMS_JSON> --seed SEED [--ttl SECS]");
                return 1;
            }
            let claims = &args[1];
            let mut seed = String::new();
            let mut ttl = 3600u64;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--seed" if i + 1 < args.len() => { seed = args[i + 1].clone(); i += 2; }
                    "--ttl" if i + 1 < args.len() => { ttl = args[i + 1].parse().unwrap_or(3600); i += 2; }
                    other => { eprintln!("unknown flag `{other}`"); return 1; }
                }
            }
            match pqc::pq_jwt_mint(claims, &seed, ttl) {
                Ok(t) => { println!("{t}"); 0 }
                Err(e) => { eprintln!("pq-jwt-mint failed: {e}"); 1 }
            }
        }
        "pq-jwt-verify" => {
            if args.len() < 2 {
                eprintln!("usage: korpost pq-jwt-verify <TOKEN> (--seed SEED | --pk-hex HEX)");
                return 1;
            }
            let tok = &args[1];
            let mut seed: Option<String> = None;
            let mut pk_hex: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--seed" if i + 1 < args.len() => { seed = Some(args[i + 1].clone()); i += 2; }
                    "--pk-hex" if i + 1 < args.len() => { pk_hex = Some(args[i + 1].clone()); i += 2; }
                    _ => { i += 1; }
                }
            }
            match pqc::pq_jwt_verify(tok, seed.as_deref(), pk_hex.as_deref(), security::now_unix_secs()) {
                Ok(payload) => {
                    println!("VALID PQ-JWT FIPS-204 ML-DSA-65\n{}", engine::pretty_json(&payload));
                    0
                }
                Err(e) => { eprintln!("pq-jwt-verify failed: {e}"); 2 }
            }
        }
        "receipt-verify" => {
            if args.len() < 2 {
                eprintln!("usage: korpost receipt-verify <RECEIPT_JSON>");
                return 1;
            }
            match pqc::pq_receipt_verify(&args[1]) {
                Ok(msg) => {
                    println!("VALID FIPS-204 RECEIPT: {msg}");
                    0
                }
                Err(e) => { eprintln!("receipt-verify failed: {e}"); 2 }
            }
        }
        "oauth-token" => {
            if args.len() < 2 {
                eprintln!("usage: korpost oauth-token <TOKEN_URL> --client-id ID --client-secret SEC [--scope S]");
                return 1;
            }
            let url = &args[1];
            let mut opts = AuthOpts::default();
            let mut i = 2;
            while i < args.len() {
                if parse_auth_flag(args, &mut i, &mut opts) {
                    continue;
                }
                i += 1;
            }
            match engine::fetch_oauth2_client_credentials(url, &opts.client_id, &opts.client_secret, &opts.scope, Some(&opts.tls)) {
                Ok(tok) => { println!("{tok}"); 0 }
                Err(e) => { eprintln!("oauth-token failed: {e}"); 1 }
            }
        }
        "vault-set" => {
            if args.len() < 3 {
                eprintln!("usage: korpost vault-set <KEY> <VALUE> [--dir WS] [--vault-key KEY]");
                return 1;
            }
            let k = &args[1];
            let v = &args[2];
            let mut ws_dir = ".korpost".to_string();
            let mut vkey: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" if i + 1 < args.len() => { ws_dir = args[i + 1].clone(); i += 2; }
                    "--vault-key" if i + 1 < args.len() => { vkey = Some(args[i + 1].clone()); i += 2; }
                    _ => { i += 1; }
                }
            }
            let master = effective_vault_key(&vkey);
            match security::vault_set(Path::new(&ws_dir), k, v, &master) {
                Ok(()) => { println!("Stored encrypted secret `{k}` in `{ws_dir}/.korpost.vault`"); 0 }
                Err(e) => { eprintln!("vault-set failed: {e}"); 1 }
            }
        }
        "vault-get" => {
            if args.len() < 2 {
                eprintln!("usage: korpost vault-get <KEY> [--dir WS] [--vault-key KEY]");
                return 1;
            }
            let k = &args[1];
            let mut ws_dir = ".korpost".to_string();
            let mut vkey: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" if i + 1 < args.len() => { ws_dir = args[i + 1].clone(); i += 2; }
                    "--vault-key" if i + 1 < args.len() => { vkey = Some(args[i + 1].clone()); i += 2; }
                    _ => { i += 1; }
                }
            }
            let master = effective_vault_key(&vkey);
            match security::vault_get(Path::new(&ws_dir), k, &master) {
                Ok(v) => { println!("{v}"); 0 }
                Err(e) => { eprintln!("vault-get failed: {e}"); 1 }
            }
        }
        "vault-list" => {
            let mut ws_dir = ".korpost".to_string();
            let mut vkey: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" if i + 1 < args.len() => { ws_dir = args[i + 1].clone(); i += 2; }
                    "--vault-key" if i + 1 < args.len() => { vkey = Some(args[i + 1].clone()); i += 2; }
                    _ => { i += 1; }
                }
            }
            let master = effective_vault_key(&vkey);
            match security::vault_list(Path::new(&ws_dir), &master) {
                Ok(keys) => {
                    for k in keys { println!("{k}"); }
                    0
                }
                Err(e) => { eprintln!("vault-list failed: {e}"); 1 }
            }
        }
        "audit-verify" => {
            if args.len() < 2 {
                eprintln!("usage: korpost audit-verify <FILE> [--audit-hmac KEY]");
                return 1;
            }
            let f = &args[1];
            let mut hkey: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--audit-hmac" && i + 1 < args.len() {
                    hkey = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match security::verify_audit_log(Path::new(f), hkey.as_deref()) {
                Ok(n) => { println!("AUDIT CHAIN VALID ({n} entries verified)"); 0 }
                Err(e) => { eprintln!("AUDIT VERIFY FAILED: {e}"); 2 }
            }
        }
        "mcp" => {
            let mut ws_dir = ".korpost".to_string();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--dir" && i + 1 < args.len() { ws_dir = args[i + 1].clone(); i += 2; } else { i += 1; }
            }
            engine::serve_postman_mcp_stdio(Path::new(&ws_dir))
        }
        "ui" => {
            let mut ws_dir = ".korpost".to_string();
            let mut listen = "127.0.0.1:7878".to_string();
            let mut vkey: Option<String> = None;
            let mut audit_log: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" if i + 1 < args.len() => { ws_dir = args[i + 1].clone(); i += 2; }
                    "--listen" if i + 1 < args.len() => { listen = args[i + 1].clone(); i += 2; }
                    "--vault-key" if i + 1 < args.len() => { vkey = Some(args[i + 1].clone()); i += 2; }
                    "--audit-log" if i + 1 < args.len() => { audit_log = Some(PathBuf::from(&args[i + 1])); i += 2; }
                    other => { eprintln!("unknown `korpost ui` flag `{other}`"); return 1; }
                }
            }
            match engine::serve_postman_ui_with_security(Path::new(&ws_dir), &listen, vkey, audit_log, None) {
                Ok(()) => 0,
                Err(e) => { eprintln!("ui error: {e}"); 1 }
            }
        }
        "--version" | "-V" | "version" => {
            println!("korpost {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "help" | "-h" | "--help" => {
            print_help();
            0
        }
        other => {
            eprintln!("unknown command `{other}` (run `korpost help`)");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run_cli(&args));
}
