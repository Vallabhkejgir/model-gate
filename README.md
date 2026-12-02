# Model-Gate

**Zero-Leak OpenAI-Compatible Gemini API Proxy with Virtual Consumer Keys, Model Allowlists, and Token Quotas**

`model-gate` lets an operator host a single private upstream Gemini API key (`GEMINI_API_KEY`) on their server and issue scoped, revocable virtual API keys (`vk_live_<id>_<secret>`) to consumers. Consumers connect using standard OpenAI SDKs or tools (`/v1/models` and `/v1/chat/completions`) while only ever accessing the specific model alias(es), token budgets, and rate limits allowed for their key.

---

## Key Capabilities

### 1. 7-Layer Zero-Leak Upstream Key Isolation
- **L1 — Credential Stripping & In-Memory Swap**: Consumer `Authorization` / `x-api-key` headers are stripped at ingress. `Authorization: Bearer <GEMINI_API_KEY>` is injected exclusively on outbound `httpx` requests to the pinned `UPSTREAM_BASE_URL`.
- **L2 — Outbound Secret Scrubber (`redact_secrets`)**: Every response payload, error message, exception string, and SSE stream line is scrubbed for the exact `GEMINI_API_KEY` (raw, URL-encoded, and Base64-encoded), `ADMIN_MASTER_KEY`, `KEY_HASH_PEPPER`, and common credential patterns (`AIza...`, `sk-...`, `Bearer ...`).
- **L3 — Upstream Error Reflection Blocker**: Raw upstream `401`, `403`, `429`, and `5xx` payloads (which can contain key hints, Google project numbers, or billing identifiers) are never forwarded to consumers.
- **L4 — Strict Response Header Allowlist**: Upstream headers (`x-goog-*`, `alt-svc`, `server`, etc.) are dropped. Only proxy-controlled headers (`Content-Type`, `Cache-Control`, `X-Proxy-Request-Id`, `X-Consumer-Key-Prefix`, `X-RateLimit-Limit-RPM`, `X-RateLimit-Remaining-RPM`, `X-Quota-Remaining-Tokens`) are emitted.
- **L5 — Explicit Route Surface Only**: Exposes only `GET /health`, `GET /v1/models`, `POST /v1/chat/completions`, and `/admin/*`. No wildcard pass-through routes exist.
- **L6 — SSRF & Redirect Immunity**: Outbound `httpx.AsyncClient(follow_redirects=False)` refuses redirects so the upstream `Authorization` header can never follow a `301/302` to an external host.
- **L7 — Global Exception Handler**: Any unhandled exception is intercepted, scrubbed through `redact_secrets()`, and returned as a clean OpenAI-formatted `500` JSON response without stack traces.

### 2. Scoped Virtual Consumer Keys (`vk_live_...`) & Dual-Engine Persistence
- Generated via CSPRNG (`vk_live_<8-hex-id>_<32-char-secret>`).
- Plaintext key is displayed **once** upon creation; only `HMAC-SHA256(KEY_HASH_PEPPER, full_key)` is stored in the database.
- **Dual-Engine Cloud Persistence (`DATABASE_URL`) + Local SQLite Fallback**:
  - Set `DATABASE_URL=postgresql://...` (Neon, Supabase, or Render PostgreSQL) so issued virtual keys and usage counters survive ephemeral container redeploys and cold starts.
  - Omit `DATABASE_URL` to automatically fall back to local SQLite in WAL mode (`DATABASE_PATH=model_gate.db`).
- **Sub-Millisecond Write-Through Key Cache (`KEY_CACHE_TTL_SECONDS`)**:
  - Verified key records are cached in memory (`~0.01ms` HMAC verification with zero network round-trip on hot `/v1/chat/completions` and `/v1/models` requests) and immediately updated or evicted on key creation, policy edits, token increments, or revocation.
- **Zero-Leak Data Hardening**:
  - `DATABASE_URL` credentials and `postgres://` / `postgresql://` / `mongodb://` URIs are scrubbed by the L2 outbound redaction engine.
  - `MAX_USAGE_LOG_ROWS` (default `5000`) automatically prunes the oldest metadata-only `usage_logs` entries while preserving cumulative token counters on `virtual_keys`.
  - `GET /admin/api/bootstrap-export` exports a zero-plaintext JSON snapshot of pre-hashed keys (`key_id`, `key_prefix`, `key_hash`, and policy limits) that can be placed in `BOOTSTRAP_KEY_RECORDS` for instant disaster-recovery seeding on startup.
- Per-key policy controls:
  - `allowed_models`: Virtual model aliases or explicit models this key can query (e.g. `["limited-default", "gemini-flash-lite"]`).
  - `max_tokens_per_request`: Hard ceiling on output tokens per completion request.
  - `max_input_chars`: Maximum total character length across input messages.
  - `rpm_limit`: Sliding-window requests-per-minute quota.
  - `token_budget`: Cumulative token ceiling across all requests (`null` or `0` = unlimited).
  - `forced_system_prompt`: Optional operator-enforced system instruction prepended to every request.
  - `is_active` & `expires_at`: Instant revocation and automatic time-based expiration.

---

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Environment
Copy `.env.example` to `.env` and set your secrets:
```bash
cp .env.example .env
```

Edit `.env`:
```ini
GEMINI_API_KEY=AIzaSyYourRealGeminiKeyHere
UPSTREAM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
ADMIN_MASTER_KEY=replace_with_a_strong_operator_master_key
KEY_HASH_PEPPER=replace_with_a_random_32_byte_pepper
DEFAULT_LIMITED_MODEL=limited-default
MODEL_MAP={"limited-default":"gemini-4-argon","gemini-flash-lite":"gemini-flash-lite-latest","gemini-flash":"gemini-flash-latest"}
```

### 3. Run the Proxy Server
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open the built-in Operator Console at:
`http://localhost:8000/admin`

---

## Operator CLI (`cli.py`)

Manage consumer keys and inspect token usage directly from the command line:

```bash
# Issue a new virtual key for a consumer
python cli.py create-key --name "alice" --models "limited-default,gemini-flash" --max-tokens 1024 --rpm 15 --budget 50000

# List all virtual keys and their current usage
python cli.py list-keys

# View aggregated token metrics and recent request logs
python cli.py usage

# Revoke a virtual key immediately
python cli.py revoke-key <key_id>
```

---

## Consumer Usage (OpenAI Python SDK)

Consumers use standard OpenAI client libraries pointed at the proxy's `/v1` base URL with their `vk_live_...` virtual key:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",
    api_key="vk_live_a1b2c3d4_your_issued_virtual_key_secret",
)

# List models permitted for this key
models = client.models.list()
print([m.id for m in models.data])

# Non-streaming chat completion
response = client.chat.completions.create(
    model="limited-default",
    messages=[{"role": "user", "content": "Explain quantum tunneling in two sentences."}],
)
print(response.choices[0].message.content)

# Streaming chat completion
stream = client.chat.completions.create(
    model="limited-default",
    messages=[{"role": "user", "content": "Write a haiku about API gateways."}],
    stream=True,
)
for chunk in stream:
    print(chunk.choices[0].delta.content or "", end="")
```

---

## Hardened Tor v3 Onion Service (`.onion`) Deployment

`model-gate` includes a zero-clearnet, zero-trust Tor v3 Hidden Service deployment blueprint (`docker-compose.onion.yml`, `Dockerfile`, `deploy/tor/`, `deploy/firewall/egress-lockdown.sh`, and `deploy/systemd/model-gate.service`):

1. **Zero Clearnet Ingress (`--uds /run/model-gate/uvicorn.sock`)**: Uvicorn binds exclusively to an in-memory `tmpfs` Unix domain socket shared with the `tor-hs` container. Zero host TCP ports are published.
2. **Physical Control-Plane Separation (`ENABLE_ADMIN_ROUTES=false`)**: On the dark-web consumer `.onion` endpoint, `/admin` and `/admin/api/*` are completely unmounted. Operator key management runs out-of-band via `docker exec model-gate-app python cli.py ...` over SQLite WAL.
3. **Mandatory Tor v3 `x25519` Client Authorization**: `deploy/tor/entrypoint.sh` refuses to start the hidden service unless at least one `*.auth` client public key is provisioned in `/var/lib/tor/model_gate/authorized_clients/`.
4. **Pre-Parse OOM Payload Cap & Zero-Fingerprint Responses**: `HardenedRequestGuardMiddleware` validates `vk_live_<8-hex>_<secret>` token format before reading request body streams, caps request bodies at `MAX_REQUEST_BODY_BYTES=262144` (256 KiB), strips `/health` metadata (`HIDE_HEALTH_DETAILS=true`), and enforces strict security headers.
5. **Outbound Egress Firewall Jail (`deploy/firewall/egress-lockdown.sh`)**: Restricts `model-gate` outbound clearnet TCP traffic exclusively to `generativelanguage.googleapis.com:443`.

### Provisioning & Launching the `.onion` Stack

#### Option A: One-Command Turnkey Bootstrap (`deploy/tor/bootstrap-onion.sh`)

Run the turnkey bootstrap script to initialize `.env` with fresh 64-hex CSPRNG secrets, mint a Tor v3 `x25519` client authorization keypair, inject `<client>.auth` into the `tor-hs` volume, launch the 2-container stack, stamp the generated 56-character `.onion` hostname into `<client>.auth_private`, and issue a scoped `vk_live_...` virtual consumer key in one command:

```bash
GEMINI_API_KEY="AIzaSyYourRealGeminiKeyHere" \
  bash deploy/tor/bootstrap-onion.sh \
    --client alice \
    --models "limited-default,gemini-flash-lite" \
    --rpm 15 \
    --budget 50000 \
    --max-tokens 1024 \
    --max-input-chars 16000 \
    --out-dir ./tor_clients
```

For offline credential generation and verification without launching Docker containers, pass `--skip-docker`:

```bash
bash deploy/tor/bootstrap-onion.sh --client alice --out-dir ./tor_clients --skip-docker
```

#### Option B: Zero-Cost Render Free Docker Deployment (`Dockerfile.onion-cloud` + `render.yaml`)

Deploy `model-gate` 24/7 for `$0` on Render's Free Docker Web Service tier (or Hugging Face Spaces Free Docker):
- **Isolated Clearnet Decoy & Built-In 24/7 Self-Keepalive (`deploy/tor/cloud_decoy_port.py`)**: Listens on `0.0.0.0:${PORT:-10000}` and returns `200 OK` (`{"status":"ok"}`) on `/` and `/health` to satisfy Render's platform health probe while having **zero** imports from `app/`, **zero** access to `/run/model-gate/uvicorn.sock`, and **zero** access to `GEMINI_API_KEY`. When Render automatically injects `RENDER_EXTERNAL_URL` (or `KEEPALIVE_URL` is configured), a background daemon thread pings `${RENDER_EXTERNAL_URL}/health` through Render's external edge load balancer every `KEEPALIVE_INTERVAL_SECONDS=600` (10 minutes) so the free instance stays awake 24/7 without needing an external UptimeRobot account.
- **Unix Socket Dark-Web Proxy**: `uvicorn` binds exclusively to `/run/model-gate/uvicorn.sock` behind the embedded `tor` Hidden Service daemon. Set `ENABLE_ADMIN_ROUTES=false` (default in `render.yaml`) for complete control-plane separation, or set `ENABLE_ADMIN_ROUTES=true` if you wish to access `/admin` inside Tor Browser over your `x25519`-authenticated `.onion` circuit.
- **Permanent `.onion` Identity & SSH-Free Key Provisioning (`deploy/tor/generate_render_onion_secrets.py`)**: Generates a permanent Tor v3 `Ed25519` master keypair + deterministic 56-character `.onion` hostname, `x25519` client authorization keypair, and a pre-minted `BOOTSTRAP_VIRTUAL_KEY` (`vk_live_...`) that is idempotently seeded on container startup without requiring paid Render SSH shell access.

```bash
# 1. Generate permanent Tor v3 Ed25519 identity, x25519 client auth, and BOOTSTRAP_VIRTUAL_KEY locally
python deploy/tor/generate_render_onion_secrets.py \
  --client alice \
  --models "limited-default,gemini-flash-lite" \
  --rpm 15 \
  --budget 50000 \
  --out-dir ./tor_clients

# 2. Deploy on Render using render.yaml (Dockerfile.onion-cloud) and paste the printed environment variables
```

#### Option C: Step-by-Step Manual Provisioning

```bash
# 1. Copy the hardened Tor environment template
cp .env.onion.example .env

# 2. Generate a Tor v3 x25519 client authorization keypair
python deploy/tor/generate_onion_client_auth.py --client alice --out-dir ./tor_client_keys

# 3. Launch the hardened 2-container stack (zero host TCP ports exposed)
docker compose -f docker-compose.onion.yml up -d --build

# 4. Issue a scoped consumer virtual key out-of-band via CLI
docker exec model-gate-app python cli.py create-key \
  --name "alice" \
  --models "limited-default,gemini-flash-lite" \
  --rpm 15 \
  --budget 50000
```

### Consumer Quick-Start Guide: Using Your Proxy API Key Over Tor (`.onion`)

If you were given a **Virtual API Key (`vk_live_...`)** and a **`.onion` Proxy Base URL** (`http://<56-char-id>.onion/v1`), this proxy is **100% OpenAI-compatible** — with one key requirement: **your traffic must route through the Tor network**. Normal internet connections cannot open `.onion` addresses.

#### 1. What You Need From the Operator
- **Proxy Base URL**: `http://<56-char-id>.onion/v1`
- **Virtual API Key**: `vk_live_<8-hex-id>_<secret>`
- **Allowed Models**: `"limited-default"`, `"gemini-flash-lite"`, or `"gemini-flash"` (as enabled on your key)

---

#### 2. Where & How You Can Use Your Key (3 Easy Options)

##### Option 1: Google Colab / Jupyter Notebook (Cloud Notebook — Zero Local Setup)
Run **Cell 1** once to start Tor inside your Colab notebook, then run **Cell 2** to use the standard `OpenAI` Python SDK:

**Cell 1 — Install & Start Tor in Colab (takes ~8 seconds):**
```python
!apt-get update -qq && apt-get install -y -qq tor
!pip install -q socksio "httpcore[socks]" "httpx[socks]" openai

import os, pathlib, subprocess, time

torrc = pathlib.Path("/tmp/colab_torrc")
torrc.write_text("SocksPort 9050\nDataDirectory /tmp/tor_data\nLog notice file /tmp/tor.log\n")
!pkill -f "tor -f /tmp/colab_torrc" || true
subprocess.Popen(["tor", "-f", "/tmp/colab_torrc"])

for _ in range(30):
    time.sleep(1)
    if pathlib.Path("/tmp/tor.log").exists() and "Bootstrapped 100%" in pathlib.Path("/tmp/tor.log").read_text():
        print("Tor is ready on socks5://127.0.0.1:9050")
        break
```

**Cell 2 — Use the OpenAI Python SDK Over Tor:**
```python
import httpx
from openai import OpenAI

client = OpenAI(
    base_url="http://<56-char-id>.onion/v1",
    api_key="vk_live_<your_virtual_key>",
    http_client=httpx.Client(
        proxy="socks5://127.0.0.1:9050",
        timeout=httpx.Timeout(connect=60.0, read=360.0, write=60.0, pool=60.0),
    ),
)

# 1. Check which models your key can access
models = client.models.list()
print("Permitted models:", [m.id for m in models.data])

# 2. Standard Chat Completion
response = client.chat.completions.create(
    model="limited-default",
    messages=[{"role": "user", "content": "Explain quantum tunneling in two sentences."}],
)
print(response.choices[0].message.content)

# 3. Streaming Chat Completion
stream = client.chat.completions.create(
    model="limited-default",
    messages=[{"role": "user", "content": "Write a haiku about dark-web APIs."}],
    stream=True,
)
for chunk in stream:
    if chunk.choices and chunk.choices[0].delta.content:
        print(chunk.choices[0].delta.content, end="", flush=True)
```

---

##### Option 2: On Your Laptop (Windows / macOS / Linux) with Tor Browser or `tor`
1. **Start Tor on your machine**:
   - **Easiest (Tor Browser)**: Open **Tor Browser** and keep it running in the background. It automatically exposes a local SOCKS5 proxy at `socks5://127.0.0.1:9150`.
   - **CLI (`tor` daemon)**: Run `tor` in the background (`apt install tor` / `brew install tor`). It exposes a local SOCKS5 proxy at `socks5://127.0.0.1:9050`.
2. **Install the Python dependencies**:
   ```bash
   pip install "httpx[socks]" socksio openai
   ```
3. **Run your Python code** (use port `9150` for Tor Browser, or `9050` for standalone `tor`):
   ```python
   import httpx
   from openai import OpenAI

   client = OpenAI(
       base_url="http://<56-char-id>.onion/v1",
       api_key="vk_live_<your_virtual_key>",
       http_client=httpx.Client(proxy="socks5://127.0.0.1:9150", timeout=120.0),
   )

   res = client.chat.completions.create(
       model="limited-default",
       messages=[{"role": "user", "content": "Hello from my laptop over Tor!"}],
   )
   print(res.choices[0].message.content)
   ```

---

##### Option 3: Terminal (`curl`) or Existing Apps Without Code Changes (`ALL_PROXY`)
- **`curl` from Terminal** (use `--socks5-hostname` so `.onion` DNS resolves inside Tor):
  ```bash
  curl --socks5-hostname 127.0.0.1:9150 \
    -H "Authorization: Bearer vk_live_<your_virtual_key>" \
    -H "Content-Type: application/json" \
    -d '{"model":"limited-default","messages":[{"role":"user","content":"Ping over Tor!"}]}' \
    "http://<56-char-id>.onion/v1/chat/completions"
  ```
- **Zero-Code-Change Mode for Existing Python / LangChain / LiteLLM Scripts**:
  Set the `ALL_PROXY` environment variable in your terminal before running your script — `httpx` and `OpenAI()` automatically route through Tor without changing a single line of Python:
  ```bash
  # Linux / macOS
  export ALL_PROXY="socks5://127.0.0.1:9150"
  export OPENAI_BASE_URL="http://<56-char-id>.onion/v1"
  export OPENAI_API_KEY="vk_live_<your_virtual_key>"

  # Windows PowerShell
  $env:ALL_PROXY="socks5://127.0.0.1:9150"
  $env:OPENAI_BASE_URL="http://<56-char-id>.onion/v1"
  $env:OPENAI_API_KEY="vk_live_<your_virtual_key>"
  ```

---

#### 3. Troubleshooting Common Consumer Errors
| Error Message | Cause | Fix |
| :--- | :--- | :--- |
| `ConnectionError` / `Name or service not known` | Your script is sending traffic over normal Wi-Fi instead of Tor. | Make sure Tor Browser (`127.0.0.1:9150`) or `tor` (`127.0.0.1:9050`) is running and `http_client=httpx.Client(proxy="socks5://...")` is set. |
| `` `socksio` package is not installed `` | Python's `httpx` needs `socksio` for SOCKS5 tunnels. | Run `pip install socksio "httpcore[socks]" "httpx[socks]"` (and restart your Jupyter/Colab kernel if `httpx` was already imported). |
| `401 Unauthorized` (`invalid_api_key`) | Your `vk_live_...` key is mistyped, expired, or revoked. | Check your `Authorization: Bearer vk_live_...` key string with the operator. |
| `403 Forbidden` (`model_not_allowed`) | You requested a model not in your key's allowlist. | Call `client.models.list()` first to see the exact model names permitted for your key. |
| `429 Too Many Requests` | You exceeded your RPM rate limit or total token budget. | Wait 60 seconds (for RPM limit) or ask the operator to increase/reset your token budget. |

---

## Running Tests

```bash
pytest -v
```
