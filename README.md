# KorPost — Ultra-Light Postman & Transfuse Alternative

**KorPost** (`korpost`) is a **502 KB (`513,144` bytes)** binary API client built with **Korus (`.kor`)** and pure-Rust `std` (zero external dependencies) using **`1.03 MiB` (`1,056 kB`)** idle RAM.

Built on the [Korus](https://github.com/onlinecloudsatish/korus) programming language and security engine.

## Comparison (Measured on Linux x86_64)

| Feature | Postman | Transfuse (README) | **KorPost** |
| :--- | :--- | :--- | :--- |
| **Disk Size (Linux)** | 479–583 MB | 9.3 MB (Mac 1.7 MB) | **502 KB** (`513,144` bytes) |
| **Idle RAM (Linux)** | 361–556 MB | 162 MB (Mac 59 MB) | **1.03 MiB** (`1,056 kB` `VmRSS` UI) |
| **External Dependencies** | Electron / Chromium | libcurl / WebView | **Zero Cargo deps (`std` only)** |
| **`.http` Plain-Text Files** | No | Yes | **Yes** |
| **Postman v2.0/v2.1 & Bruno Import** | Yes | Yes | **Yes** |
| **Environments (`{{var}}`)** | Yes | No | **Yes (`--env`)** |
| **Response Assertions** | Yes | No | **Yes (`--assert-status`, `--assert-contains`)** |
| **MCP Server (Stdio JSON-RPC)** | Partial | Yes | **Yes (Auto Secret Redaction)** |
| **Security & SSRF Guard** | No | Basic | **Yes (`Secret` leak block + metadata SSRF guard)** |

---

## Simple Installation

```bash
git clone https://github.com/onlinecloudsatish/korpost.git
cd korpost
cargo install --path . --locked
korpost --version
```

Or run the `.kor` workflow directly with `korus`:

```bash
korus check app/korpost.kor
korus test app/korpost.kor
korus run app/korpost.kor
```

---

## Quick Usage

```bash
# Send an HTTP/HTTPS request, pretty-print JSON, assert response, and save as `.korpost/users.http`
korpost send GET https://httpbin.org/json --save users --assert-status 200

# Import existing Postman v2.0/v2.1 or Bruno `.bru` collections
korpost import-postman collection.postman_collection.json --out .korpost
korpost import-bruno ./bruno-collection --out .korpost

# List saved `.http` requests
korpost list --dir .korpost

# Run a saved `.http` request with Environment {{var}} JSON & assertions
korpost run users --dir .korpost --env prod.env.json --assert-status 200 --assert-contains slideshow

# Launch the concurrent local Web UI (~1.03 MiB RSS)
korpost ui --dir .korpost --listen 127.0.0.1:7878

# Launch the secret-redacted MCP stdio server for AI agents
korpost mcp --dir .korpost
```

---

## Verification

```bash
cargo test
korus audit . --os all --strict
```
