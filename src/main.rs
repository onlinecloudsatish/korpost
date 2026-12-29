mod engine;

use std::fs;
use std::path::Path;

fn print_help() {
    println!(
        "korpost {} — Ultra-light API Client (Postman & Transfuse Alternative, pure-Rust std + Korus)

USAGE:
  korpost <COMMAND> [ARGS]

COMMANDS:
  send <METHOD> <URL> [-H K:V] [-d BODY] [--env FILE.json] [--save NAME] [--dir WS] [--assert-status CODE] [--assert-contains STR]
  run <NAME> [--dir WS] [--env FILE.json] [--assert-status CODE] [--assert-contains STR]
  list [--dir WS]
  import-postman <FILE.json> [--out WS]
  import-bruno <PATH> [--out WS]
  mcp [--dir WS]
  ui [--dir WS] [--listen 127.0.0.1:7878]
  --version | -V | help",
        env!("CARGO_PKG_VERSION")
    );
}

fn run_cli(args: &[String]) -> i32 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("help");
    match sub {
        "send" => {
            if args.len() < 3 {
                eprintln!("usage: korpost send <METHOD> <URL> [-H K:V] [-d BODY] [--env FILE.json] [--save NAME] [--dir WS] [--assert-status CODE] [--assert-contains STR]");
                return 1;
            }
            let method = args[1].clone();
            let mut url = args[2].clone();
            let mut headers: Vec<(String, String, bool)> = Vec::new();
            let mut body = String::new();
            let mut env_file: Option<String> = None;
            let mut save_name: Option<String> = None;
            let mut ws_dir = ".korpost".to_string();
            let mut exp_status: Option<u16> = None;
            let mut exp_sub = String::new();

            let mut i = 3;
            while i < args.len() {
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
            if let Some(ref ef) = env_file {
                if let Ok(raw) = fs::read_to_string(ef) {
                    let env_map = engine::parse_env_json(&raw);
                    url = engine::resolve_env_vars(&url, &env_map);
                    body = engine::resolve_env_vars(&body, &env_map);
                    for (_, v, _) in &mut headers {
                        *v = engine::resolve_env_vars(v, &env_map);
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
            match engine::send_http_request(&method, &url, &headers, &body) {
                Ok(resp) => {
                    println!(
                        "HTTP {} {} | {} ms | {} bytes\n{}",
                        resp.status, resp.status_text, resp.elapsed_ms, resp.size_bytes, resp.pretty_body
                    );
                    if let Some(code) = exp_status {
                        if let Err(e) = engine::assert_response(&resp, code, &exp_sub) {
                            eprintln!("{e}");
                            return 2;
                        }
                    } else if !exp_sub.is_empty() {
                        if let Err(e) = engine::assert_response(&resp, 0, &exp_sub) {
                            eprintln!("{e}");
                            return 2;
                        }
                    }
                    0
                }
                Err(e) => {
                    eprintln!("send error: {e}");
                    1
                }
            }
        }
        "run" => {
            if args.len() < 2 {
                eprintln!("usage: korpost run <NAME> [--dir WS] [--env FILE.json] [--assert-status CODE] [--assert-contains STR]");
                return 1;
            }
            let name = &args[1];
            let mut ws_dir = ".korpost".to_string();
            let mut env_file: Option<String> = None;
            let mut exp_status: Option<u16> = None;
            let mut exp_sub = String::new();
            let mut i = 2;
            while i < args.len() {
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
            if let Some(ref ef) = env_file {
                if let Ok(raw) = fs::read_to_string(ef) {
                    let env_map = engine::parse_env_json(&raw);
                    req.url = engine::resolve_env_vars(&req.url, &env_map);
                    req.body = engine::resolve_env_vars(&req.body, &env_map);
                    for (_, v, _) in &mut req.headers {
                        *v = engine::resolve_env_vars(v, &env_map);
                    }
                }
            }
            match engine::send_http_request(&req.method, &req.url, &req.headers, &req.body) {
                Ok(resp) => {
                    println!(
                        "HTTP {} {} | {} ms | {} bytes\n{}",
                        resp.status, resp.status_text, resp.elapsed_ms, resp.size_bytes, resp.pretty_body
                    );
                    if let Some(code) = exp_status {
                        if let Err(e) = engine::assert_response(&resp, code, &exp_sub) {
                            eprintln!("{e}");
                            return 2;
                        }
                    } else if !exp_sub.is_empty() {
                        if let Err(e) = engine::assert_response(&resp, 0, &exp_sub) {
                            eprintln!("{e}");
                            return 2;
                        }
                    }
                    0
                }
                Err(e) => {
                    eprintln!("run error: {e}");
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
        "mcp" => {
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
            engine::serve_postman_mcp_stdio(Path::new(&ws_dir))
        }
        "ui" => {
            let mut ws_dir = ".korpost".to_string();
            let mut listen = "127.0.0.1:7878".to_string();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" if i + 1 < args.len() => {
                        ws_dir = args[i + 1].clone();
                        i += 2;
                    }
                    "--listen" if i + 1 < args.len() => {
                        listen = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown `korpost ui` flag `{other}`");
                        return 1;
                    }
                }
            }
            match engine::serve_postman_ui(Path::new(&ws_dir), &listen, None) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("ui error: {e}");
                    1
                }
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
