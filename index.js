/**
 * dsh-mcp-tls-trust — 让 DeepSeek Harness 信任内网 HTTPS / MCP 服务。
 *
 * 两种模式（可单独使用，也可同时开启）：
 *   1. certificates: [...] —— 追加信任指定的 PEM 证书（推荐，不关闭校验）。apply 时读取每个 PEM
 *      文件并校验，用 `tls.setDefaultCACertificates([...existing, ...pem])` 追加进默认 CA 列表。
 *   2. insecureSkipVerify: true —— 完全不校验证书（省事，但有中间人风险，仅限可信内网）。
 *      运行时设置 NODE_TLS_REJECT_UNAUTHORIZED=0，无需导出或指定任何证书；禁用插件即恢复。
 * 空配置时两种模式都不启用，什么都不改。
 *
 * 生效范围与代价：
 *   - 对整个 DSH 进程的 Node 默认 TLS 栈生效（包括 MCP 连接器的连接验证、tools/list 与工具调用）；
 *   - 只对 apply 之后新建立的 TLS 连接生效；
 *   - 不写入系统信任库，DSH 退出后失效；重启后由插件再次注入（配置随 profile 持久化）。
 *   - 证书到期 / 更换后，替换证书文件并重载插件（或在 DSH 中重启）即可。
 *
 * 重要限制：DSH 桌面端宿主跑在 Electron 的 BoringSSL TLS 栈上。BoringSSL 只接受
 * basicConstraints=CA:TRUE 的证书作为信任锚；CA:FALSE 的自签站点证书（很多一键自签脚本的产物）
 * 即使加入默认 CA 列表也不会通过校验。loadCertificates 会标出 ca / selfSigned，
 * partitionTrustAnchors 在 BoringSSL 下拒绝非 CA 证书并给出可操作的报错。
 *
 * 卸载 / 禁用插件（或修改配置触发重载）时，通过 ctx.effect 的清理函数只移除本插件追加的证书。
 */
import { readFileSync } from 'node:fs'
import { isAbsolute } from 'node:path'
import { X509Certificate } from 'node:crypto'
import tls from 'node:tls'

export const name = 'mcp-tls-trust'

/** 不依赖任何可选的 DSH 服务，只需要宿主注入的 logger / effect。 */
export const inject = []

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g

/** 当前运行时是否使用 BoringSSL（Electron / Node.js 官方 Electron 发行版；process.versions.openssl 为 0.0.0）。 */
export function isBoringSSL() {
  return /^0\.0\.0($|\.)/.test(process.versions.openssl || '')
}

/**
 * 读取并校验证书文件，返回证书信息与规范化后的 PEM。
 * 任何路径非法、文件不可读、文件里没有 PEM 证书、证书无法解析都会抛出带文件名的错误，
 * 让插件在加载阶段就明确失败，而不是静默地“没生效”。
 *
 * @param {readonly string[]} paths 证书文件绝对路径
 * @returns {{ path: string, pem: string, subject: string, issuer: string, validTo: string, ca: boolean, selfSigned: boolean }[]}
 */
export function loadCertificates(paths) {
  const certs = []
  for (const raw of paths ?? []) {
    if (typeof raw !== 'string' || raw.trim() === '') {
      throw new Error('[dsh-mcp-tls-trust] certificates 中存在空路径或非字符串项')
    }
    const path = raw.trim()
    if (!isAbsolute(path)) {
      throw new Error(
        '[dsh-mcp-tls-trust] certificates 必须是绝对路径: ' + path,
      )
    }
    let text
    try {
      text = readFileSync(path, 'utf8')
    } catch (err) {
      throw new Error('[dsh-mcp-tls-trust] 无法读取证书文件 ' + path + ': ' + err.message)
    }
    const blocks = text.match(PEM_CERT_RE) ?? []
    if (blocks.length === 0) {
      throw new Error(
        '[dsh-mcp-tls-trust] 文件 ' + path + ' 中没有 PEM 证书（-----BEGIN CERTIFICATE-----）',
      )
    }
    for (const block of blocks) {
      let x509
      try {
        x509 = new X509Certificate(block)
      } catch (err) {
        throw new Error('[dsh-mcp-tls-trust] 文件 ' + path + ' 包含无法解析的证书: ' + err.message)
      }
      certs.push({
        path,
        pem: x509.toString(),
        subject: x509.subject,
        issuer: x509.issuer,
        validTo: x509.validTo,
        ca: x509.ca === true,
        selfSigned: x509.issuer === x509.subject,
      })
    }
  }
  return certs
}

/**
 * 把证书分成可作为信任锚的 / 不可用的两组。
 * BoringSSL（Electron 宿主）只接受 CA:TRUE 的证书作为信任锚；OpenSSL 还允许 CA:FALSE 的自签站点证书。
 * 非自签又不是 CA 的证书（某张站点证书）在任何运行时都不能当锚用。
 * @param {ReturnType<typeof loadCertificates>} certs
 * @param {boolean} [boringSSL] 默认取 isBoringSSL()
 */
export function partitionTrustAnchors(certs, boringSSL = isBoringSSL()) {
  const usable = []
  const rejected = []
  for (const c of certs) {
    if (c.ca || (!boringSSL && c.selfSigned)) usable.push(c)
    else rejected.push(c)
  }
  return { usable, rejected }
}

/** 合并证书列表并按 PEM 文本去重；已有列表的顺序保持不变。 */
export function mergeCertificates(base, added) {
  const out = []
  const seen = new Set()
  for (const pem of [...base, ...added]) {
    if (seen.has(pem)) continue
    seen.add(pem)
    out.push(pem)
  }
  return out
}

function describe(c) {
  return c.path + '（' + c.subject + '，有效期至 ' + c.validTo + '）'
}

/**
 * 开启跳过 TLS 证书校验（insecureSkipVerify）。
 * 通过运行时设置 NODE_TLS_REJECT_UNAUTHORIZED=0 实现：Node 的 https / tls / 内置 fetch（undici）会接受任意证书，
 * 包括 CA:FALSE 的自签站点证书，无需指定证书；Electron/BoringSSL 宿主同样生效（已实测）。
 * 卸载 / 禁用 / 重载时恢复变量原值。
 * @param {any} ctx DSH Host 插件上下文
 */
export function applyInsecureSkipVerify(ctx) {
  ctx.effect(() => {
    const before = process.env.NODE_TLS_REJECT_UNAUTHORIZED
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
    const msg =
      '[dsh-mcp-tls-trust] insecureSkipVerify 已开启：本 DSH 进程的所有 HTTPS / MCP 连接将跳过证书校验，' +
      '存在中间人攻击风险，仅应在完全可信的内网环境使用；禁用插件或修改配置即可恢复校验'
    if (typeof ctx.logger?.warn === 'function') ctx.logger.warn(msg)
    else ctx.logger?.info?.(msg)
    return () => {
      if (before === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = before
      ctx.logger?.info?.('[dsh-mcp-tls-trust] 已关闭 insecureSkipVerify，TLS 证书校验恢复')
    }
  })
}

/**
 * 插件入口。
 * @param {any} ctx DSH Host 插件上下文
 * @param {{ certificates?: string[], insecureSkipVerify?: boolean }} config 插件配置
 */
export function apply(ctx, config) {
  if (typeof tls.getCACertificates !== 'function' || typeof tls.setDefaultCACertificates !== 'function') {
    throw new Error(
      '[dsh-mcp-tls-trust] 当前 Node.js 运行时不支持 tls.setDefaultCACertificates / tls.getCACertificates（需要 Node.js 24+）',
    )
  }
  const insecure = config?.insecureSkipVerify
  if (insecure !== undefined && typeof insecure !== 'boolean') {
    throw new Error('[dsh-mcp-tls-trust] insecureSkipVerify 必须是布尔值（true / false），当前为: ' + JSON.stringify(insecure))
  }
  if (insecure === true) applyInsecureSkipVerify(ctx)
  const files = Array.isArray(config?.certificates) ? config.certificates : []
  const certs = loadCertificates(files)
  if (certs.length === 0) {
    if (insecure !== true) {
      ctx.logger?.info?.('[dsh-mcp-tls-trust] 未配置 certificates / insecureSkipVerify，不追加任何证书，默认 CA 列表未改动')
    }
    return
  }
  const boringSSL = isBoringSSL()
  const { usable, rejected } = partitionTrustAnchors(certs, boringSSL)
  if (rejected.length > 0) {
    const msg =
      '[dsh-mcp-tls-trust] 以下证书不能作为信任锚：' + rejected.map(describe).join('；') +
      '。原因：basicConstraints=CA:FALSE 且不是受信 CA 签发的根/中间证书' +
      (boringSSL ? '，而当前 DSH 宿主使用 Electron 的 BoringSSL TLS 栈，只把 CA:TRUE 的证书当作信任锚' : '') +
      '。请改为配置签发它的根 CA / 中间 CA，或在生成自签证书时加上 ' +
      'basicConstraints=critical,CA:TRUE 与 keyUsage=critical,keyCertSign,cRLSign。'
    if (usable.length === 0) throw new Error(msg)
    if (typeof ctx.logger?.warn === 'function') ctx.logger.warn(msg)
    else ctx.logger?.info?.(msg)
  }
  const added = [...new Set(usable.map((c) => c.pem))]

  ctx.effect(() => {
    const before = tls.getCACertificates('default')
    const next = mergeCertificates(before, added)
    tls.setDefaultCACertificates(next)
    const effective = tls.getCACertificates('default')
    ctx.logger?.info?.(
      '[dsh-mcp-tls-trust] 已追加信任 ' + added.length + ' 张证书（默认 CA 列表 ' + before.length + ' → ' + effective.length +
        '）：' + usable.map(describe).join('；'),
    )
    return () => {
      // 只撤销本插件追加的证书；期间若有别处改动过默认列表，也不覆盖那些改动。
      const current = tls.getCACertificates('default')
      const addedSet = new Set(added)
      const beforeSet = new Set(before)
      const remaining = current.filter((pem) => !addedSet.has(pem) || beforeSet.has(pem))
      tls.setDefaultCACertificates(remaining)
      ctx.logger?.info?.('[dsh-mcp-tls-trust] 已撤销追加的证书，默认 CA 列表恢复为 ' + remaining.length + ' 张')
    }
  })
}
