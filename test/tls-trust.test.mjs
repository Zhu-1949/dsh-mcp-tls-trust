// 运行：node --test test/
// 测试用 openssl 在临时目录生成自签证书，全部用后即删；不依赖 DSH 运行时，只需 Node.js 24+。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import https from 'node:https'
import tls from 'node:tls'
import { X509Certificate } from 'node:crypto'
import { apply, loadCertificates, mergeCertificates, partitionTrustAnchors, isBoringSSL, applyInsecureSkipVerify } from '../index.js'

// 测试进程可能继承宿主的 NODE_TLS_REJECT_UNAUTHORIZED=0（插件开启跳过校验时），
// 这里先清掉，保证“未配置时不校验证书”的断言测的是插件本身的行为。
const ambientTlsReject = process.env.NODE_TLS_REJECT_UNAUTHORIZED
delete process.env.NODE_TLS_REJECT_UNAUTHORIZED
process.on('exit', () => {
  if (ambientTlsReject === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED
  else process.env.NODE_TLS_REJECT_UNAUTHORIZED = ambientTlsReject
})

const defaultCAs = () => tls.getCACertificates('default')

function makeCert(dir, name) {
  const key = join(dir, name + '.key')
  const cert = join(dir, name + '.crt')
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '2',
    '-subj', '/CN=' + name + '.test', '-keyout', key, '-out', cert,
    '-addext', 'subjectAltName=DNS:' + name + '.test,IP:127.0.0.1',
  ], { stdio: 'pipe' })
  return { key, cert, pem: readFileSync(cert, 'utf8') }
}

function makeCtx() {
  const disposers = []
  const infos = []
  const warns = []
  return {
    disposers,
    infos,
    warns,
    logger: { info: (m) => infos.push(m), warn: (m) => warns.push(m) },
    effect(fn) { const dispose = fn(); if (typeof dispose === 'function') disposers.push(dispose) },
  }
}

async function probe(port) {
  return new Promise((resolve) => {
    const req = https.get({ host: '127.0.0.1', port, path: '/', agent: false }, (res) => {
      let body = ''
      res.on('data', (c) => { body += c })
      res.on('end', () => resolve({ ok: true, status: res.statusCode, body }))
    })
    req.on('error', (err) => resolve({ ok: false, code: err.code, message: err.message }))
  })
}

test('未配置证书时不改动默认 CA 列表', () => {
  const before = defaultCAs()
  const ctx = makeCtx()
  apply(ctx, { certificates: [] })
  assert.equal(defaultCAs().length, before.length)
  assert.deepEqual(ctx.disposers, [])
})

test('非法配置在加载阶段明确报错', () => {
  assert.throws(() => loadCertificates(['relative/path.crt']), /绝对路径/)
  assert.throws(() => loadCertificates(['']), /空路径/)
  const dir = mkdtempSync(join(tmpdir(), 'dsh-tls-trust-'))
  try {
    const notPem = join(dir, 'not-a-cert.crt')
    writeFileSync(notPem, 'hello')
    assert.throws(() => loadCertificates([notPem]), /没有 PEM 证书/)
    assert.throws(() => loadCertificates([join(dir, 'missing.crt')]), /无法读取证书文件/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('mergeCertificates 去重且保持原有顺序', () => {
  assert.deepEqual(mergeCertificates(['a', 'b'], ['b', 'c', 'a', 'd']), ['a', 'b', 'c', 'd'])
})

test('追加证书后可连接自签 HTTPS 服务，卸载后恢复原默认 CA', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-tls-trust-'))
  const before = defaultCAs()
  let server
  let ctx
  try {
    const c = makeCert(dir, 'intranet-mcp')
    const x509 = new X509Certificate(c.pem)
    assert.match(x509.subject, /intranet-mcp\.test/)

    server = https.createServer({ key: readFileSync(c.key), cert: c.pem }, (req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true }))
    })
    await new Promise((r) => server.listen(0, '127.0.0.1', r))
    const port = server.address().port

    // 未注入前，Node fetch 因自签证书失败
    await assert.rejects(fetch('https://127.0.0.1:' + port + '/'), (err) => {
      assert.match(String(err.cause?.code || err.message), /SELF_SIGNED|DEPTH_ZERO/)
      return true
    })

    ctx = makeCtx()
    apply(ctx, { certificates: [c.cert] })
    assert.equal(defaultCAs().length, before.length + 1)

    const res = await fetch('https://127.0.0.1:' + port + '/')
    assert.equal(res.status, 200)
    assert.deepEqual(await res.json(), { ok: true })

    // tls.connect 同样信任（MCP 连接器底层走默认 TLS 栈）
    const tlsRes = await new Promise((resolve, reject) => {
      const sock = tls.connect({ host: '127.0.0.1', port, servername: 'intranet-mcp.test' }, () => {
        resolve({ authorized: sock.authorized, protocol: sock.getProtocol() })
        sock.end()
      })
      sock.on('error', reject)
    })
    assert.equal(tlsRes.authorized, true)

    // 宿主日志包含证书主题与有效期
    assert.ok(ctx.infos.some((m) => m.includes('已追加信任 1 张证书') && m.includes('intranet-mcp.test')))

    // 清理后恢复原默认 CA，且新连接（不复用上面的 keep-alive 连接）重新被拒绝
    ctx.disposers.forEach((d) => d())
    assert.equal(defaultCAs().length, before.length)
    const after = await probe(port)
    assert.equal(after.ok, false)
    assert.match(String(after.code || after.message), /SELF_SIGNED|DEPTH_ZERO/)
  } finally {
    if (ctx) for (const d of ctx.disposers.splice(0)) d()
    if (server) await new Promise((r) => server.close(r))
    rmSync(dir, { recursive: true, force: true })
  }
})


test('BoringSSL 下 CA:FALSE 的自签站点证书被拒绝，CA:TRUE 根证书可用', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-tls-trust-'))
  try {
    // 生成一张 CA:FALSE 的自签站点证书（很多一键自签脚本的产物）
    const leafKey = join(dir, 'leaf.key')
    const leafCert = join(dir, 'leaf.crt')
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '2',
      '-subj', '/CN=leaf.test', '-keyout', leafKey, '-out', leafCert,
      '-addext', 'subjectAltName=DNS:leaf.test',
      '-addext', 'basicConstraints=critical,CA:FALSE',
      '-addext', 'keyUsage=digitalSignature,keyEncipherment',
    ], { stdio: 'pipe' })
    const leaf = { cert: leafCert }
    const caKey = join(dir, 'root.key')
    const caCert = join(dir, 'root.crt')
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '2',
      '-subj', '/CN=root.test', '-keyout', caKey, '-out', caCert,
      '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    ], { stdio: 'pipe' })
    const certs = loadCertificates([leaf.cert, caCert])
    assert.equal(certs.length, 2)
    assert.equal(certs[0].ca, false)
    assert.equal(certs[0].selfSigned, true)
    assert.equal(certs[1].ca, true)
    assert.equal(certs[1].selfSigned, true)

    const onBoring = partitionTrustAnchors(certs, true)
    assert.deepEqual(onBoring.usable.map((c) => c.path), [caCert])
    assert.deepEqual(onBoring.rejected.map((c) => c.path), [leaf.cert])

    // 纯 OpenSSL 运行时允许自签站点证书作为锚
    const onOpenSSL = partitionTrustAnchors(certs, false)
    assert.equal(onOpenSSL.usable.length, 2)
    assert.equal(onOpenSSL.rejected.length, 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('insecureSkipVerify: true 跳过证书校验（接受 CA:FALSE 自签站点证书），卸载后恢复校验', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-tls-trust-'))
  const orig = process.env.NODE_TLS_REJECT_UNAUTHORIZED
  let server
  let ctx
  try {
    const c = makeCert(dir, 'insecure-leaf')
    server = https.createServer({ key: readFileSync(c.key), cert: c.pem }, (req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true }))
    })
    await new Promise((r) => server.listen(0, '127.0.0.1', r))
    const port = server.address().port

    // 未开启前，自签站点证书被拒绝
    await assert.rejects(fetch('https://127.0.0.1:' + port + '/'), (err) => {
      assert.match(String(err.cause?.code || err.message), /SELF_SIGNED|DEPTH_ZERO|UNABLE_TO_VERIFY/)
      return true
    })

    ctx = makeCtx()
    apply(ctx, { insecureSkipVerify: true })
    assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED, '0')
    const res = await fetch('https://127.0.0.1:' + port + '/', { dispatcher: undefined })
    assert.equal(res.status, 200)
    assert.deepEqual(await res.json(), { ok: true })
    assert.ok(ctx.warns.some((m) => m.includes('insecureSkipVerify 已开启')))

    // 卸载后恢复校验：新连接（不复用 keep-alive）重新被拒绝
    ctx.disposers.splice(0).forEach((d) => d())
    assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED, orig)
    const after = await probe(port)
    assert.equal(after.ok, false)
    assert.match(String(after.code || after.message), /SELF_SIGNED|DEPTH_ZERO|UNABLE_TO_VERIFY/)
  } finally {
    if (ctx) ctx.disposers.splice(0).forEach((d) => d())
    if (orig === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED
    else process.env.NODE_TLS_REJECT_UNAUTHORIZED = orig
    if (server) await new Promise((r) => server.close(r))
    rmSync(dir, { recursive: true, force: true })
  }
})

test('insecureSkipVerify 非布尔值在加载阶段明确报错', () => {
  const ctx = makeCtx()
  assert.throws(() => apply(ctx, { insecureSkipVerify: 'yes' }), /布尔值/)
  assert.throws(() => apply(ctx, { insecureSkipVerify: 1 }), /布尔值/)
})

test('未开启 insecureSkipVerify 时不设置环境变量', () => {
  const orig = process.env.NODE_TLS_REJECT_UNAUTHORIZED
  delete process.env.NODE_TLS_REJECT_UNAUTHORIZED
  try {
    apply(makeCtx(), {})
    apply(makeCtx(), { insecureSkipVerify: false })
    assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED, undefined)
  } finally {
    if (orig === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED
    else process.env.NODE_TLS_REJECT_UNAUTHORIZED = orig
  }
})

test('同一个文件包含多张证书时全部追加；证书主题可读', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-tls-trust-'))
  try {
    const a = makeCert(dir, 'chain-a')
    const b = makeCert(dir, 'chain-b')
    const bundle = join(dir, 'bundle.pem')
    writeFileSync(bundle, a.pem + '\n' + b.pem)
    const certs = loadCertificates([bundle])
    assert.equal(certs.length, 2)
    assert.match(certs[0].subject, /chain-a\.test/)
    assert.match(certs[1].subject, /chain-b\.test/)
    assert.ok(certs[0].validTo.length > 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})