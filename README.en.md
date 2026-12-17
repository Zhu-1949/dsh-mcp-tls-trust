# dsh-mcp-tls-trust

A DeepSeek Harness (DSH) host plugin that adds trust for PEM certificates used by DSH HTTPS and MCP connections (for example an intranet insight3 `/api/mcp` endpoint) **without disabling certificate verification**.

## What it fixes

DSH's MCP connector (`dsh-mcp-connector`) validates connections and runs `tools/list` / tool calls through Node's default TLS stack. It does not read the OS trust store, and its connection schema has no custom CA / skip-verify field. When a server chain is not trusted it reports:

> 连接验证失败：TLS/网络连接被远端重置，服务可能要求专线、VPN 或来源 IP 白名单

The real error is `DEPTH_ZERO_SELF_SIGNED_CERT` / `UNABLE_TO_VERIFY_LEAF_SIGNATURE`, which the connector classifies as a generic TLS error. This plugin appends the configured certificates to the process's default CA list (`tls.setDefaultCACertificates`) so server certificates issued by those anchors pass verification.

## Important limitation: DSH desktop uses BoringSSL and only CA:TRUE anchors

The DSH desktop host runs on Electron's TLS stack (`process.versions.openssl === '0.0.0'`, BoringSSL), not plain Node/OpenSSL. Verified on Electron 44 / Node 24.22:

- A **`basicConstraints=CA:FALSE` self-signed leaf** (the default output of `openssl req -x509` and many quick scripts) is still rejected with `UNABLE_TO_VERIFY_LEAF_SIGNATURE` even after being added to the default CA list or passed as an explicit `ca` — BoringSSL does not accept non-CA certificates as trust anchors.
- A root CA (or intermediate CA) with `basicConstraints=critical,CA:TRUE` works. A self-signed certificate with `CA:TRUE`, `serverAuth` EKU and correct SAN also works as its own anchor.
- Plain Node.js (OpenSSL) does accept `CA:FALSE` self-signed leaves via default CA; that behavior is preserved in this codebase for OpenSSL runtimes.

`loadCertificates` reports each certificate's `ca` and `selfSigned` flags. On BoringSSL, `apply` throws an actionable error when a `CA:FALSE` non-CA certificate is configured; if usable anchors are also present, it logs a warning and appends only the usable ones.

### Preparing certificates that DSH can trust

Option A (recommended): a private root CA signs the server certificate; the client trusts the root.

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
  -subj "/CN=Insight Intranet Root CA" -keyout ca.key -out ca.crt \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=insight3"
printf "subjectAltName=IP:192.168.231.85,DNS:insight3\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 825 -sha256 -extfile ext.cnf
```

Configure the absolute path of `ca.crt` in the plugin; deploy `server.crt` + `server.key` on the server.

Option B: one self-signed certificate as its own anchor, which must carry CA:TRUE plus serverAuth and SAN:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 825 -sha256 \
  -subj "/CN=insight3" -keyout server.key -out server.crt \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=IP:192.168.231.85"
```

Then configure the absolute path of `server.crt`. Option C: switch to a publicly trusted CA (Let's Encrypt / enterprise PKI) and drop this plugin.

## Behavior and limits

- **Append only, never disable verification**: does not set `NODE_TLS_REJECT_UNAUTHORIZED`, does not replace `fetch`, does not patch the connector; unconfigured certificates stay untrusted.
- **Scope**: the DSH process's Node default TLS stack, only for new TLS connections opened after load/reload (reconnect the MCP connection once).
- **No OS trust store writes**: process-local; gone when DSH exits, re-applied at next start from the persisted profile config.
- **Rotation**: replace the certificate file contents and reload the plugin (edit the config row or restart DSH).
- **No Config schema export**: zero dependencies; configured via `config.certificates` (absolute paths) in the profile override row. Each file may contain one or more PEM certificates. Unreadable file / no PEM / unparsable certificate fails plugin load with a clear error.
- **Disable or uninstall revokes**: `ctx.effect` cleanup removes only the certificates this plugin added, restoring the previous default CA list.

## Install

### Option 1: DSH plugin manager (recommended)

1. Place the repo anywhere on the machine, e.g. `git clone https://github.com/Zhu-1949/dsh-mcp-tls-trust.git ~/dsh-mcp-tls-trust`.
2. Ask the agent to call `plugin_manager`, or in DSH: **Plugins** → **Add plugin** → select the local directory. The `mcp-tls-trust` row then appears under **Settings → Plugins**.

```json
{ "action": "install_bundle", "target": "/Users/you/dsh-mcp-tls-trust" }
```

### Option 2: Configure certificates

After install, `certificates` is empty and nothing changes. Override the plugin row in the profile's `cordis.patch.yml` (e.g. `~/.dsh/profiles/desktop/cordis.patch.yml`):

```yaml
- id: mcp-tls-trust
  config:
    certificates:
      - /absolute/path/to/ca.crt
```

> Use an override row keyed by `- id:`; do not edit the package's own `cordis.patch.yml`. Profile configuration is managed by the app. Reload by calling `plugin_manager` `set_plugin` (`enabled: true`) or restarting DSH.

### Getting the server certificate

```bash
# For inspection only: skip verification to fetch the certificate itself; DSH verifies on connect.
openssl s_client -connect 192.168.231.85:8001 -showcerts </dev/null 2>/dev/null | \
  openssl x509 -outform PEM > ~/insight3-server.crt
```

The certificate must contain the hostname/IP the client actually connects to in its SAN (e.g. `IP:192.168.231.85`). The plugin only establishes trust; it cannot fix a name/SAN mismatch.

### Verify

After reload, the log shows:

```
[dsh-mcp-tls-trust] 已追加信任 1 张证书（默认 CA 列表 118 → 119）：/Users/you/ca.crt（subject=…，有效期至 …）
```

Then re-validate the connection under **Settings → MCP connections**. If it still fails, check the connector's error class: `auth` (401) means TLS passed and the problem is the token; if it is still `tls`, check the SAN, whether the anchor is CA:TRUE, and whether the connection was re-established after reload.

## Tests

Requires Node.js 24+ and the `openssl` CLI (tests generate temporary certificates and delete them afterwards):

```bash
node --test test/*.test.mjs
```

Covered: empty config leaves default CAs unchanged; invalid path/non-PEM errors; dedupe; fetch and tls.connect work against a server issued by the added CA; unloading restores the original CA list and new connections are rejected again; `CA:FALSE` self-signed leaves are rejected on BoringSSL while a `CA:TRUE` root is usable.

## License

MIT
