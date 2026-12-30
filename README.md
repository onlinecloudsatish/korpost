# KorPost — Enterprise Post-Quantum API Client (Postman & Transfuse Alternative)

**KorPost** (`korpost`) is a **648 KB (`662,992` bytes)** standalone enterprise API client built with **Korus (`.kor`)** multi-agent orchestration ([`app/korpost.kor`](app/korpost.kor)) and pure-Rust `std` (zero external Cargo dependencies) running at **`1.28 MiB` (`1,312 kB`)** idle RAM — including full Interactive Web UI, **NIST FIPS 204 ML-DSA-65** Post-Quantum JWTs & Signed Request Receipts, batch suite runner with request chaining, multipart uploads, binary downloads, WebSocket testing, OAuth 2.0, mTLS, HMAC-SHA256 signing, ChaCha20-Poly1305 Encrypted Vault, and a tamper-evident SHA-256/HMAC audit trail.

Built on the [Korus](https://github.com/onlinecloudsatish/korus) programming language and security engine.

## Comparison (Measured on Linux x86_64)

| Feature | Postman | Transfuse (README) | **KorPost** |
| :--- | :--- | :--- | :--- |
| **Disk Size (Linux)** | 479–583 MB | 9.3 MB (Mac 1.7 MB) | **648 KB** (`662,992` bytes) |
| **Idle RAM (Linux)** | 361–556 MB | 162 MB (Mac 59 MB) | **1.28 MiB** (`1,312 kB` `VmRSS` Web UI) |
| **External Dependencies** | Electron / Chromium | libcurl / WebView | **Zero Cargo deps (`std` only)** |
| **Interactive Web UI** | Heavy Desktop | Native WebView | **Full UI (Collections, Auth, mTLS, PQC, OAuth2, Import, WS, Run Suite, JWT Inspector)** |
| **Collection Runner & Chaining** | Yes | No | **Yes (`korpost run-all --extract var=json.path`)** |
| **Multipart Upload & Binary Save** | Yes | Limited | **Yes (`-F k=v`, `-F file=@path`, `--out file.bin`)** |
| **WebSocket Client** | Yes | No | **Yes (`korpost ws ws://... -m msg` & UI tab)** |
| **Postman v2.0/v2.1 & Bruno Import** | Yes | Yes | **Yes (CLI + Web UI tab)** |
| **Environments & OS Env** | Yes | No | **Yes (`{{var}}`, `${ENV_VAR}`, `{{vault:KEY}}`)** |
| **Enterprise Auth** | OAuth/Basic/JWT | Headers only | **JWT HS256, OAuth2, mTLS (verified w/ OpenSSL TLS 1.3), Basic, HMAC-SHA256** |
| **Post-Quantum Cryptography** | No | No | **FIPS 204 `ML-DSA-65` PQ-JWT & Signed Receipts** |
| **Encrypted Secret Vault** | Cloud Sync | Plaintext | **ChaCha20-Poly1305 AEAD + HKDF-SHA256 (`.korpost.vault`)** |
| **Tamper-Evident Audit Trail** | Enterprise Plan | No | **SHA-256 + HMAC Hash-Chained Log (`audit-verify`)** |
| **MCP Server (Stdio JSON-RPC)** | Partial | Yes | **Yes (Auto Secret Redaction)** |

---

## Simple Installation

```bash
git clone https://github.com/onlinecloudsatish/korpost.git
cd korpost
cargo install --path . --locked
korpost --version
```

Run & verify the Korus `.kor` multi-agent application directly:

```bash
korus check app/korpost.kor
korus test app/korpost.kor
korus eval app/korpost.kor
korus run app/korpost.kor
```

---

## Quick Usage

### 1. Full Interactive Web UI
```bash
korpost ui --dir .korpost --listen 127.0.0.1:7878 --vault-key "$KORPOST_VAULT_KEY" --audit-log audit.jsonl
```

### 2. Batch Suite Chaining, Multipart, WebSocket & Binary Downloads
```bash
# Run all saved `.http` requests, extracting token from login response into `{{api_tok}}`
korpost run-all --dir .korpost --extract api_tok=auth.token --assert-status 200

# Multipart upload + binary download
korpost send POST https://httpbin.org/post -F kind=demo -F file=@./payload.bin --out response.json

# WebSocket client
korpost ws ws://127.0.0.1:9001/chat -m "hello-korpost"
```

### 3. Enterprise Auth, Post-Quantum `ML-DSA-65`, Encrypted Vault & Audit Trail
```bash
# Encrypted ChaCha20-Poly1305 secret vault
korpost vault-set API_KEY "sk-live-secret" --dir .korpost --vault-key "master-pass"

# Send using Vault secret + FIPS 204 PQ-JWT + FIPS 204 Signed Receipt + HMAC Request Sign + Audit Log
korpost send POST https://api.example.com/v1/orders \
  --dir .korpost --vault-key "master-pass" \
  -H "X-API-Key: {{vault:API_KEY}}" \
  --pq-jwt-seed "my-pq-seed" \
  --pq-receipt-seed "my-rcpt-seed" \
  --hmac-secret "my-hmac-sec" \
  --audit-log audit.jsonl --audit-hmac "audit-mac-key" \
  --assert-status 200

# Verify Post-Quantum Receipt & Hash-Chained Audit Log
korpost receipt-verify '<PQ_RECEIPT_JSON>'
korpost audit-verify audit.jsonl --audit-hmac "audit-mac-key"

# OAuth 2.0 Client Credentials + mTLS client certificate
korpost send GET https://mtls.example.com/data \
  --oauth-token-url https://auth.example.com/oauth/token \
  --client-id svc-1 --client-secret "$CLIENT_SECRET" \
  --cert client.pem --key client.key --cacert ca.pem

# Post-Quantum & Classic JWT tools
korpost pq-jwt-mint '{"sub":"pqc-svc"}' --seed "my-pq-seed" --ttl 3600
korpost pq-jwt-verify "<TOKEN>" --seed "my-pq-seed"
korpost jwt-mint '{"sub":"api","role":"admin"}' --secret "sec" --ttl 3600
korpost jwt-decode "<TOKEN>"
korpost jwt-verify "<TOKEN>" --secret "sec"
```

---

## Verification

```bash
cargo test
korus audit . --os all --strict
korus mcp-audit . --strict
korus pq-audit app/korpost.kor --strict
```
