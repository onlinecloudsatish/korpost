# KorPost — Enterprise Ultra-Light Postman & Transfuse Alternative

**KorPost** (`korpost`) is a **573 KB (`586,304` bytes)** standalone enterprise API client built with **Korus (`.kor`)** and pure-Rust `std` (zero external Cargo dependencies) running at **`1.21 MiB` (`1,236 kB`)** idle RAM — including an interactive Web UI, JWT HS256, OAuth 2.0, mTLS, HMAC-SHA256 signing, ChaCha20-Poly1305 Encrypted Vault, and a tamper-evident SHA-256/HMAC audit trail.

Built on the [Korus](https://github.com/onlinecloudsatish/korus) programming language and security engine.

## Comparison (Measured on Linux x86_64)

| Feature | Postman | Transfuse (README) | **KorPost** |
| :--- | :--- | :--- | :--- |
| **Disk Size (Linux)** | 479–583 MB | 9.3 MB (Mac 1.7 MB) | **573 KB** (`586,304` bytes) |
| **Idle RAM (Linux)** | 361–556 MB | 162 MB (Mac 59 MB) | **1.21 MiB** (`1,236 kB` `VmRSS` Web UI) |
| **External Dependencies** | Electron / Chromium | libcurl / WebView | **Zero Cargo deps (`std` only)** |
| **Interactive Web UI** | Heavy Desktop | Native WebView | **Built-in Dark Multi-Tab Web UI** |
| **`.http` Plain-Text Files** | No | Yes | **Yes** |
| **Postman v2.0/v2.1 & Bruno Import** | Yes | Yes | **Yes** |
| **Environments & OS Env** | Yes | No | **Yes (`{{var}}`, `${ENV_VAR}`, `{{vault:KEY}}`)** |
| **Response Assertions** | Yes | No | **Yes (`--assert-status`, `--assert-contains`)** |
| **Enterprise Auth** | OAuth/Basic/JWT | Basic Headers | **JWT HS256 (`mint`/`decode`/`verify`), OAuth2, mTLS, Basic, HMAC-SHA256** |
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

Or check/run the `.kor` workflow directly with `korus`:

```bash
korus check app/korpost.kor
korus test app/korpost.kor
korus run app/korpost.kor
```

---

## Quick Usage

### 1. Interactive Web UI
```bash
korpost ui --dir .korpost --listen 127.0.0.1:7878 --vault-key "$KORPOST_VAULT_KEY" --audit-log audit.jsonl
```
Includes clickable collection sidebar, search filter, `Save`, `Body` (with `Pretty JSON`), `Headers`, `Auth (Bearer / Basic / JWT Mint / HMAC-SHA256)`, `Env & Vault`, and `JWT Inspector`.

### 2. Encrypted Vault, JWT, OAuth 2.0, mTLS, HMAC & Audit Trail
```bash
# Encrypt secrets at rest (ChaCha20-Poly1305 AEAD, HKDF-SHA256)
korpost vault-set API_KEY "sk-live-secret" --dir .korpost --vault-key "master-pass"
korpost vault-list --dir .korpost --vault-key "master-pass"

# Send using vault secret + JWT HS256 + HMAC-SHA256 signature + tamper-evident audit log
korpost send POST https://api.example.com/v1/orders \
  --dir .korpost --vault-key "master-pass" \
  -H "X-API-Key: {{vault:API_KEY}}" \
  --jwt-secret "my-jwt-sec" --jwt-claims '{"sub":"svc-orders","role":"admin"}' \
  --hmac-secret "my-hmac-sec" \
  --audit-log audit.jsonl --audit-hmac "audit-mac-key" \
  --assert-status 200

# Verify audit chain integrity (detects 1-byte tampering)
korpost audit-verify audit.jsonl --audit-hmac "audit-mac-key"

# OAuth 2.0 Client Credentials + mTLS client certificate
korpost send GET https://mtls.example.com/data \
  --oauth-token-url https://auth.example.com/oauth/token \
  --client-id svc-1 --client-secret "$CLIENT_SECRET" \
  --cert client.pem --key client.key --cacert ca.pem

# Standalone JWT tools
korpost jwt-mint '{"sub":"api","role":"admin"}' --secret "sec" --ttl 3600
korpost jwt-decode "<TOKEN>"
korpost jwt-verify "<TOKEN>" --secret "sec"
```

### 3. Import Postman / Bruno & Redacted MCP Server
```bash
korpost import-postman collection.postman_collection.json --out .korpost
korpost import-bruno ./bruno-collection --out .korpost
korpost list --dir .korpost
korpost run my_req --dir .korpost --env prod.env.json --assert-status 200
korpost mcp --dir .korpost
```

---

## Verification

```bash
cargo test
korus audit . --os all --strict
```
