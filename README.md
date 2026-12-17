# dsh-mcp-tls-trust

DeepSeek Harness（DSH）Host 插件：让 DSH 的 HTTPS 与 MCP 连接能连上证书不受系统信任的内网服务（典型场景：自建 insight3 的 `/api/mcp` 自签 HTTPS）。提供两种模式，可单独或同时使用：

| 模式 | 配置 | 适用场景 |
| --- | --- | --- |
| **跳过证书校验**（省事） | `insecureSkipVerify: true` | 完全可信的内网，不想导出/指定任何证书文件 |
| **追加信任证书**（更安全） | `certificates: [/abs/path/ca.crt]` | 有可用的根 CA / 中间 CA（`CA:TRUE`）时推荐 |

默认两项都不开启，不做任何改动。禁用插件即恢复默认校验。

## 解决什么问题

DSH 的 MCP 连接器（`dsh-mcp-connector`）的连接验证、`tools/list` 与工具调用走 Node.js 默认 TLS 栈，不读取系统信任库，连接器 schema 也没有自定义 CA / 跳过校验的字段。连接内网 HTTPS 服务时若证书链不被信任，会报：

> 连接验证失败：TLS/网络连接被远端重置，服务可能要求专线、VPN 或来源 IP 白名单

实际原因是 `fetch` 返回 `DEPTH_ZERO_SELF_SIGNED_CERT` / `UNABLE_TO_VERIFY_LEAF_SIGNATURE`（证书链不被信任），连接器把这类错误统一归类为 TLS 错误。本插件把指定证书追加进 Node 当前进程的默认 CA 列表（`tls.setDefaultCACertificates`），让所配置的信任锚签发的服务证书能通过校验。

## 模式一：跳过证书校验（`insecureSkipVerify`）—— 无需指定任何证书

在 profile 的 `cordis.patch.yml` 里覆盖本插件行：

```yaml
- id: mcp-tls-trust
  config:
    certificates: []
    insecureSkipVerify: true
```

等价于在 DSH 进程内设置 `NODE_TLS_REJECT_UNAUTHORIZED=0`：Node 的 `https` / `tls` / 内置 `fetch`（undici）不再校验证书，自签站点证书（包括 `CA:FALSE` 的）直接放行，**不需要导出或提供任何证书文件**。DSH 桌面端（Electron/BoringSSL）已实测生效：`fetch` 对本机自签 HTTPS 返回 200。

- 生效范围：**整个 DSH 进程**的所有 HTTPS / MCP 连接（不仅是当前这个连接），且只对 `apply` / 重载之后**新建**的 TLS 连接生效（已建立的 keep-alive 连接需要重连一次）。
- 风险：关闭了证书校验后，进程内任何 HTTPS 请求都可能被中间人拦截/伪造，Node 会打印 `Warning: Setting the NODE_TLS_REJECT_UNAUTHORIZED environment variable to '0' ...`。**仅应在完全可信的内网使用**；能拿到 `CA:TRUE` 的根 CA 时优先用 `certificates` 模式。
- 关闭方式：把 `insecureSkipVerify` 改为 `false`（或删掉该行）并重载插件/重启 DSH；清理函数会把 `NODE_TLS_REJECT_UNAUTHORIZED` 恢复为加载前的值（原本没有则删除）。
- 两种模式可以同时配置：`insecureSkipVerify: true` 时证书校验已整体关闭，`certificates` 的追加可信列表不再有实际意义但不会报错。

## 模式二：追加信任指定证书（`certificates`）

在 profile 的 `cordis.patch.yml` 里覆盖本插件行：

```yaml
- id: mcp-tls-trust
  config:
    certificates:
      - /absolute/path/to/ca.crt
```

### 重要限制：DSH 桌面端是 BoringSSL，只接受 CA:TRUE 的信任锚

DSH 桌面端宿主运行在 Electron 的 TLS 栈上（`process.versions.openssl` 为 `0.0.0`，即 BoringSSL），而不是纯 Node.js 的 OpenSSL。实测（Electron 44 / Node 24.22）：

- `basicConstraints=CA:FALSE` 的**自签站点证书**（很多一键自签脚本 / `openssl req -x509` 默认产物）即使加入默认 CA 列表、或作为显式 `ca` 传入，BoringSSL 仍报 `UNABLE_TO_VERIFY_LEAF_SIGNATURE`——BoringSSL 不会把非 CA 证书当作信任锚。
- `basicConstraints=critical,CA:TRUE` 的根 CA（或中间 CA）加入后可正常通过校验；带 `serverAuth` EKU 与正确 SAN 的自签证书若同时带 `CA:TRUE` 也可作为自身信任锚。
- 纯 Node.js（OpenSSL）下对 `CA:FALSE` 自签证书设置默认 CA 是可行的；同一份代码在两种运行时都保留了该行为。

因此 `loadCertificates` 会标出每张证书的 `ca` / `selfSigned`；`apply` 在 BoringSSL 下遇到 `CA:FALSE` 且非 CA 的证书会**直接抛出带处理办法的错误**（若同时配置了可用 CA，则记录 warning 并只追加可用 CA）。

### 如何为内网服务准备可被信任的证书

方案 A（推荐）：用自建根 CA 签发服务证书，客户端只信任根 CA。

```bash
# 根 CA（CA:TRUE）
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
  -subj "/CN=Insight Intranet Root CA" -keyout ca.key -out ca.crt \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 服务证书（SAN 必须包含客户端实际访问的 IP / 域名）
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=insight3"
printf "subjectAltName=IP:192.168.231.85,DNS:insight3\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 825 -sha256 -extfile ext.cnf
```

插件配置里填 `ca.crt` 的绝对路径；服务端部署 `server.crt` + `server.key`。

方案 B：单张自签证书自任信任锚，必须显式带 CA:TRUE（同时保留 serverAuth 与 SAN）：

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 825 -sha256 \
  -subj "/CN=insight3" -keyout server.key -out server.crt \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=IP:192.168.231.85"
```

然后客户端插件配置填 `server.crt` 的绝对路径。

方案 C（长期）：换用公共受信 CA 证书（如 Let's Encrypt / 企业内网 PKI），无需本插件。

## 行为与限制

- **`certificates` 模式只追加、不关闭校验**：不设置 `NODE_TLS_REJECT_UNAUTHORIZED`，不替换 `fetch`，不改连接器代码；不信任未被配置的证书。
- **`insecureSkipVerify` 模式会关闭校验**：设置 `NODE_TLS_REJECT_UNAUTHORIZED=0`，卸载/禁用时恢复原值。
- **生效范围**：DSH 进程内的 Node 默认 TLS 栈，只对加载/重载之后新建的 TLS 连接生效（MCP 连接需要重连一次才会用到新的信任列表）。
- **不写系统信任库**：仅当前 DSH 进程；DSH 退出后失效，重启后由插件重新注入。
- **证书管理**：证书到期或更换后，替换证书文件内容并重载插件（修改配置行或重启 DSH）即可。
- **不导出 Config schema**：插件零依赖，配置由 profile 中的插件行 `config.certificates` 传入；路径必须是绝对路径，每个文件可包含一张或多张 PEM 证书，文件无法读取 / 无 PEM / 证书无法解析时插件加载失败并在日志中说明原因。
- **卸载/禁用即撤销**：通过 `ctx.effect` 清理，仅移除本插件追加的证书，恢复原默认 CA 列表。

## 兼容性

- `engines.dsh`：`^0.2.2-rc.1 || ^0.3.0-rc.1`（Node.js 24+）。支持 DSH 0.2.2 系列（含 `0.2.2-rc.5`）与 0.3.0 系列；`0.4.0` 及以上的预发布/正式版不在本版本的支持范围内。
- 在 DSH 0.2.2-rc.5 所用的 cordis 4.1.0 下已验证：插件挂载为 active、`insecureSkipVerify` 生效并在卸载时恢复环境变量、非法配置使插件加载失败、日志输出正常。0.2.2 使用 OpenSSL 3.5 的 primary runtime Node，而不是 Electron 的 BoringSSL 栈；两种运行时都在本包支持范围内。
- 不要求精确版本豁免。安装时 DSH 只检查本包的 `engines.dsh`，不会因版本不符被跳过。

## 安装

### 方式一：DSH 插件管理（推荐）

1. 将本仓库放到本机任意目录（例如 `git clone https://github.com/Zhu-1949/dsh-mcp-tls-trust.git ~/dsh-mcp-tls-trust`）。
2. 在 DSH 中让 Agent 调用 `plugin_manager`，或直接手动：**插件** → **添加插件** → 选择本地目录 `~/dsh-mcp-tls-trust`。安装后插件行 `mcp-tls-trust` 出现在 **设置 → 插件**。

通过 `plugin_manager` 安装：

```json
{ "action": "install_bundle", "target": "/Users/you/dsh-mcp-tls-trust" }
```

### 方式二：配置模式

默认安装后 `certificates` 为空、`insecureSkipVerify` 为 `false`，不会改动任何东西。在 profile 的 `cordis.patch.yml`（如 `~/.dsh/profiles/desktop/cordis.patch.yml`）里覆盖本插件行的配置，二选一：

```yaml
# 模式一：跳过校验（不需要证书文件）
- id: mcp-tls-trust
  config:
    insecureSkipVerify: true
```

```yaml
# 模式二：追加信任证书（推荐；需 CA:TRUE）
- id: mcp-tls-trust
  config:
    certificates:
      - /absolute/path/to/ca.crt
```

> 请以 **`- id:` 覆盖行**的方式写，不要直接改插件包内的 `cordis.patch.yml`；DSH 的 profile 配置由应用管理。用 `plugin_manager` 的 `set_plugin`（`enabled: true`）或重启 DSH 让新配置重载。

### 获取服务端证书（仅 `certificates` 模式需要）

```bash
# 从服务端导出（忽略校验仅用于取出证书本身；校验由 DSH 客户端完成）
openssl s_client -connect 192.168.231.85:8001 -showcerts </dev/null 2>/dev/null | \
  openssl x509 -outform PEM > ~/insight3-server.crt
```

证书需包含服务端实际使用的主机名或 IP 的 SAN（例如 `IP:192.168.231.85`）；本插件不会把不匹配的证书变成匹配，只负责信任。

### 验证

重启或重载后，日志中会出现：

```
[dsh-mcp-tls-trust] 已追加信任 1 张证书（默认 CA 列表 118 → 119）：/Users/you/ca.crt（subject=…，有效期至 …）
```

然后在 **设置 → MCP 连接** 重新验证连接即可。若仍失败，先看连接器返回的错误类别：`auth`（401）说明 TLS 已通过，问题在 Token；仍是 `tls` 则核对证书 SAN、是否覆盖了实际访问的 IP/域名、信任锚是否为 CA:TRUE，以及是否在重载后重连。

## 本地测试

需要 Node.js 24+ 与 `openssl` 命令行（测试在临时目录生成自签证书，结束后立即删除）：

```bash
node --test test/*.test.mjs
```

测试覆盖：未配置时不做任何改动、非法路径/非 PEM 报错、多证书去重、追加后 `fetch` 与 `tls.connect` 可连接自签 CA 签发的 HTTPS、卸载后恢复原 CA 且新连接重新被拒绝、BoringSSL 下 `CA:FALSE` 自签证书被拒绝而 `CA:TRUE` 根证书可用、`insecureSkipVerify: true` 跳过校验且卸载后恢复、非布尔值报错。

## License

MIT
