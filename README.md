# SentinelX

SentinelX is an analyst-focused SIEM for genuine Windows and Linux endpoint telemetry. The local application includes Wazuh Indexer ingestion, normalization, deterministic detections, event correlation, persistence, incident workflow, and a Streamlit console. It does not generate demo events or insert synthetic telemetry.

## Architecture

```text
Windows 11 ARM64                         Kali Linux ARM64
Sysmon + Wazuh Agent                     Wazuh Agent
            \                              /
             +---- Wazuh Manager (Linux) -+
                         |
                Wazuh Indexer (OpenSearch)
             Wazuh 5 event streams / Wazuh 4 alerts
                         |
          SentinelX read-only Indexer poller
                         |
      Normalize + deduplicate + detect/correlate
                         |
         PostgreSQL (lab default: local SQLite)
                         |
          Incidents, ATT&CK, analyst workflow
                         |
            Streamlit analyst dashboard
```

The Mac is the development and analyst workstation, not the Wazuh Manager. The manager and indexer belong on a dedicated Linux system/VM; endpoint agents send telemetry to Wazuh. SentinelX queries the Indexer's OpenSearch-compatible API, not the Wazuh Manager API. Wazuh 5 event streams use the `wazuh-events-v5-*` pattern and `@timestamp`; Wazuh 4 deployments can use `wazuh-alerts-4.x-*` and `timestamp`. Wazuh's collection and native rules remain distinct from SentinelX's custom processing.

### Data and safety decisions

- Use Wazuh Indexer for source search and PostgreSQL for multi-endpoint deployments; local SQLite is the no-service lab default. PostgreSQL stores SentinelX-owned normalized events, incidents, and JSONB source payloads. No separate search cluster is planned for SentinelX's initial scope.
- Make ingestion idempotent using the upstream Wazuh index and document identifier, with a unique database constraint. Retain source event identifiers and timestamps to support audit and replay.
- Keep raw source records and normalized fields distinguishable. Preserve the original event alongside normalized host, timestamp, source, event ID, severity, and category.
- Threat-intelligence requests are disabled by default. When explicitly enabled, only an analyst-selected public IP is sent to AbuseIPDB; event records and private IPs are not sent. Results are cached locally for 24 hours.
- Response requests are audited as analyst workflow only. Approval does not issue a command; no automatic isolation, process termination, or network blocking is implemented.
- Credentials and secrets belong in local environment/configuration, never in source control. Use least-privilege read-only access for Wazuh ingestion where feasible and protect database/API traffic with authentication and TLS in deployment.

## macOS setup (Apple silicon)

The system Python on some Macs is older than this project's minimum. Install a supported Python with Homebrew, then create an isolated environment:

```sh
brew install python@3.12
"$(brew --prefix python@3.12)/bin/python3.12" --version
"$(brew --prefix python@3.12)/bin/python3.12" -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python --version
python -m unittest discover -s tests -v
```

The runtime dependencies are installed by `pip install -e .`. The SQLite lab database is created locally and excluded from Git. For multi-endpoint use, set `DATABASE_URL` to a PostgreSQL URL in `.env`.

## Run the local application

```sh
cp .env.example .env
python -m sentinelx init-db
```

Configure the Wazuh Indexer REST URL, a read-only account, and the index pattern in `.env`. For Wazuh 5, use `WAZUH_INDEX_PATTERN=wazuh-events-v5-*` and `WAZUH_TIMESTAMP_FIELD=@timestamp`. For Wazuh 4, use `WAZUH_INDEX_PATTERN=wazuh-alerts-4.x-*` and `WAZUH_TIMESTAMP_FIELD=timestamp`.

To display Wazuh agent connection status, also configure the read-only Manager API endpoint and credentials (`WAZUH_API_URL`, `WAZUH_API_USERNAME`, and `WAZUH_API_PASSWORD`). The Indexer and Manager API credentials are independent. For optional IP reputation checks, set `THREAT_INTEL_ENABLED=true` and `ABUSEIPDB_API_KEY`; lookups still require an analyst to select an IP and press **Enrich selected IP**. Only globally routable IP addresses are accepted.

Run these in separate terminals after configuring Wazuh:

```sh
source .venv/bin/activate
python -m sentinelx check-indexer
python -m sentinelx ingest
```

```sh
source .venv/bin/activate
streamlit run src/sentinelx/dashboard.py --server.address 127.0.0.1
```

To start all locally configured SentinelX components with the existing Wazuh SSH key and saved `.env` credentials:

```sh
./start-sentinelx.sh
```

The start script reopens Wazuh Manager and Indexer SSH tunnels, starts continuous ingestion, and starts the Streamlit dashboard on `http://127.0.0.1:8501`. It is safe to rerun; existing components are reused.

## Analyst console

The Streamlit console at `http://127.0.0.1:8501` is organized around a persistent left sidebar with four grouped sections:

- **Monitor** — Overview, Alerts, Incidents, Live Events
- **Investigate** — Threat Hunting, Endpoints, Network, ATT&CK Coverage
- **Intelligence** — Threat Intelligence
- **Operations** — Detection Rules, Data Sources, System Health, Settings

The sidebar collapses to reclaim space and reopens from the expand control in the header. Overview KPI cards are fully clickable and deep-link to the relevant page (for example, the severity cards open **Alerts** pre-filtered by that severity), so navigating never requires re-applying filters by hand.

The console ships in **light mode by default**; the header theme control switches to dark mode for the session. Indexer and Manager API status refresh live and are re-probed whenever the page is reloaded, so a transient Wazuh error clears itself without restarting the app. The interface renders only real Wazuh telemetry — no demo or synthetic events are ever shown.

### Live Wazuh lab

The verified lab topology uses:

- Wazuh VM address: `192.168.64.19`
- Wazuh Indexer: loopback port `9200` on the VM
- Wazuh Manager API: loopback port `55000` on the VM
- Mac Indexer tunnel: `127.0.0.1:19200`
- Mac Manager API tunnel: `127.0.0.1:15500`
- SSH key: `~/.ssh/sentinelx-wazuh`

The tunnels are required because the Wazuh APIs are loopback-only on the manager VM. They can be started manually with:

```sh
ssh -N -i ~/.ssh/sentinelx-wazuh \
  -L 127.0.0.1:19200:127.0.0.1:9200 \
  -L 127.0.0.1:15500:127.0.0.1:55000 \
  ubuntu@192.168.64.19
```

`start-sentinelx.sh` performs this setup automatically and also starts ingestion and the dashboard. Status is refreshed live without requiring a manual browser refresh. On refresh, Wazuh and endpoint status are probed again.

For a different lab host, configure tunnel variables before starting:

```sh
export SENTINELX_WAZUH_HOST=192.168.64.19
export SENTINELX_WAZUH_SSH_USER=ubuntu
export SENTINELX_SSH_KEY="$HOME/.ssh/sentinelx-wazuh"
./start-sentinelx.sh
```

### Security before publishing

- Never commit `.env`, SQLite databases, private keys, or `*-ca.pem` files.
- Rotate the Wazuh credentials if they were ever shared outside the trusted lab or pasted into chat.
- Use read-only Wazuh accounts and local TLS CA bundles.
- The dashboard binds only to `127.0.0.1` and has no authentication; do not expose it publicly.

Without Indexer configuration, the dashboard starts with an explicit empty state. It never inserts demo or synthetic records. `python -m sentinelx ingest --once` performs one poll for troubleshooting. Keep TLS verification enabled; set `WAZUH_CA_BUNDLE` to the lab CA certificate when needed rather than disabling verification.

The analyst response queue records requests to escalate, preserve logs, or request a manual endpoint review. It does not enforce analyst identity or execute any response. The dashboard has no login, so bind it to loopback and do not expose it to an untrusted network. Domain reputation lookups are not implemented. Keep TLS verification enabled; set `WAZUH_CA_BUNDLE` to the lab CA certificate when needed rather than disabling verification.

## Current status

- Implemented locally: Wazuh 4/5-shaped normalization, read-only Indexer polling, idempotent storage, authentication and PowerShell detections, event correlation, recent-baseline network novelty, ATT&CK mapping, incident notes/status, optional Manager API agent status, opt-in IP reputation, audited manual-response requests, CLI, and dashboard.
- Console UI: grouped sidebar navigation, collapsible sidebar with an always-available expand control, clickable KPI cards that deep-link into filtered views, light-mode default with a dark theme toggle, and live status refresh on reload.
- Verified locally: 18 unit tests on Python 3.12.
- Live lab: Wazuh Indexer and Manager API connections verified through SSH tunnels.
- Live endpoint: the Wazuh agent `Spiderman` is reporting `active` at `192.168.64.18`.
- Pending: Kali Linux agent setup and end-to-end detection verification against controlled activity.
- No sample or fabricated security events are included in the dashboard.