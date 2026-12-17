// HTTP sync compression: negotiation, gzip framing, bounded uploads and no side effects on a
// failed decode. Fixtures are synthetic; no message content is logged.
import { test, expect } from 'bun:test'
import { randomBytes } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { open, app, relayTenant } from '../server'
import { sha } from '../accounts'
import {
  GzipDecodeError, gzipBytes, parseAcceptEncoding, parseContentEncoding, readBoundedBody,
  ungzipSingleMember,
} from '../compression'

const SALT = 'test-salt'
const url = 'http://relay.test'
const PUB = (c: string) => c.repeat(43)

const setup = () => {
  const db = open(':memory:', { owner: 'relay@test', salt: SALT })
  const handler = app(db)
  const tenant = relayTenant(db)
  let nextDevice = 0

  const device = (kind: 'machine' | 'phone', name: string, pubkey = PUB('A')) => {
    const token = randomBytes(32).toString('base64url')
    const deviceId = `dev_${randomBytes(16).toString('hex')}`
    db.run(
      `insert into devices (kind, name, token_hash, pubkey, tenant_id, acked, served, device_id)
       values (?, ?, ?, ?, ?, 0, 1000000, ?)`,
      [kind, name, sha(token), pubkey, tenant, deviceId],
    )
    nextDevice++
    return { token, pubkey, deviceId }
  }

  const message = (id: string, type: string, body: unknown, machine: string, dir: 'up' | 'down' = 'up') =>
    db.run(
      `insert into messages (id, machine, dir, json, tenant_id, created) values (?, ?, ?, ?, ?, ?)`,
      [id, machine, dir, JSON.stringify({ id, type, session_id: 's1', body }), tenant, Date.now()],
    )

  const send = (
    token: string,
    body: string | Uint8Array | unknown,
    headers: Record<string, string> = {},
  ) => {
    const payload = typeof body === 'string' || body instanceof Uint8Array ? body : JSON.stringify(body)
    return handler.fetch(new Request(`${url}/v1/sync`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...headers },
      body: payload,
    }))
  }

  return { db, handler, tenant, device, message, send }
}

const decoded = (raw: Uint8Array) => JSON.parse(Buffer.from(ungzipSingleMember(raw, 5 * 1024 * 1024)).toString('utf8'))
const rawBytes = async (res: Response) => new Uint8Array(await res.arrayBuffer())

test('Accept-Encoding negotiation follows RFC 9110 tokens, weights and wildcards', () => {
  const cases: [string | null, { gzip: boolean; identity: boolean }][] = [
    [null, { gzip: false, identity: true }],
    ['', { gzip: false, identity: true }],
    ['identity', { gzip: false, identity: true }],
    ['gzip', { gzip: true, identity: true }],
    ['GZIP', { gzip: true, identity: true }],
    ['gzip, identity', { gzip: true, identity: true }],
    ['gzip;q=0', { gzip: false, identity: true }],
    ['identity;q=0', { gzip: false, identity: false }],
    ['gzip;q=0, identity;q=0', { gzip: false, identity: false }],
    ['gzip;q=0.5, identity;q=0.1', { gzip: true, identity: true }],
    ['*', { gzip: true, identity: true }],
    ['*;q=0', { gzip: false, identity: false }],
    ['*;q=0, identity', { gzip: false, identity: true }],
    ['*;q=0, gzip', { gzip: true, identity: false }],
    ['gzip;q=0, *;q=1', { gzip: false, identity: true }],
    ['identity;q=0, *;q=1', { gzip: true, identity: false }],
    ['br', { gzip: false, identity: true }],
    ['br, gzip', { gzip: true, identity: true }],
    ['gzip;q=1.5', { gzip: false, identity: true }],
    ['gzip;q=0.1234', { gzip: false, identity: true }],
    ['gzip;level=1', { gzip: false, identity: true }],
    ['gzip,', { gzip: false, identity: true }],
    ['gzip;q=0.123', { gzip: true, identity: true }],
  ]
  for (const [header, expected] of cases) expect(parseAcceptEncoding(header), header ?? 'null').toEqual(expected)
})

test('Content-Encoding accepts identity or a single gzip and rejects stacked values', () => {
  expect(parseContentEncoding(null)).toBe('identity')
  expect(parseContentEncoding('')).toBe('identity')
  expect(parseContentEncoding('identity')).toBe('identity')
  expect(parseContentEncoding('gzip')).toBe('gzip')
  expect(parseContentEncoding(' GZip ')).toBe('gzip')
  expect(parseContentEncoding('gzip, gzip')).toBe('unsupported')
  expect(parseContentEncoding('br')).toBe('unsupported')
  expect(parseContentEncoding('gzip;q=1')).toBe('unsupported')
})

test('single-member gzip decoding rejects stacked, trailing, truncated and corrupt input', async () => {
  const plain = Buffer.from('x'.repeat(4000))
  const gz = new Uint8Array(gzipSync(plain))
  expect(Buffer.from(ungzipSingleMember(gz, 10_000)).equals(plain)).toBe(true)

  const stacked = new Uint8Array(Buffer.concat([gz, gzipSync(Buffer.from('second'))]))
  expect(() => ungzipSingleMember(stacked, 10_000)).toThrow(GzipDecodeError)

  const trailing = new Uint8Array(Buffer.concat([gz, Buffer.from('junk')]))
  expect(() => ungzipSingleMember(trailing, 10_000)).toThrow(GzipDecodeError)

  expect(() => ungzipSingleMember(gz.subarray(0, gz.length - 4), 10_000)).toThrow(GzipDecodeError)

  const badCRC = gz.slice()
  badCRC[badCRC.length - 8] ^= 0xff
  expect(() => ungzipSingleMember(badCRC, 10_000)).toThrow(GzipDecodeError)

  const badSize = gz.slice()
  badSize[badSize.length - 4] ^= 0xff
  expect(() => ungzipSingleMember(badSize, 10_000)).toThrow(GzipDecodeError)

  const tooBig = new Uint8Array(await gzipBytes(Buffer.from('y'.repeat(1000))))
  expect(() => ungzipSingleMember(tooBig, 100)).toThrow(GzipDecodeError)
  try { ungzipSingleMember(tooBig, 100) } catch (e) { expect((e as GzipDecodeError).status).toBe(413) }

  const empty = new Uint8Array(gzipSync(Buffer.alloc(0)))
  expect(ungzipSingleMember(empty, 10).length).toBe(0)
})

test('bounded body reads reject declared and streamed oversize input', async () => {
  const small = new Request(url, { method: 'POST', body: new Uint8Array(10) })
  expect(await readBoundedBody(small, 10)).toEqual({ ok: true, bytes: new Uint8Array(10) })
  const big = new Request(url, { method: 'POST', body: new Uint8Array(11) })
  expect(await readBoundedBody(big, 10)).toEqual({ ok: false, status: 413 })
  const declared = new Request(url, { method: 'POST', headers: { 'content-length': '999' }, body: new Uint8Array(1) })
  expect(await readBoundedBody(declared, 10)).toEqual({ ok: false, status: 413 })
})

test('successful sync responses gzip only when negotiated, with Vary and no-store', async () => {
  const { device, message, send } = setup()
  const machine = device('machine', 'mac')
  const phone = device('phone', 'iPhone')
  for (let i = 0; i < 20; i++) message(`m${i}`, 'agent_reply', { text: 'z'.repeat(300) }, machine.deviceId)

  const gz = await send(phone.token, { after: 0, wait: 0, protocol: 2 }, { 'accept-encoding': 'gzip, identity' })
  expect(gz.status).toBe(200)
  expect(gz.headers.get('content-encoding')).toBe('gzip')
  expect(gz.headers.get('vary')).toBe('Accept-Encoding')
  expect(gz.headers.get('cache-control')).toBe('no-store')
  expect(gz.headers.get('x-perch-sync-upload')).toBe('gzip-v1')
  const raw = await rawBytes(gz)
  expect(raw[0]).toBe(0x1f)
  expect(raw[1]).toBe(0x8b)
  expect(decoded(raw).inbox).toHaveLength(20)

  const identity = await send(phone.token, { after: 0, wait: 0, protocol: 2 }, { 'accept-encoding': 'identity' })
  expect(identity.status).toBe(200)
  expect(identity.headers.get('content-encoding')).toBeNull()
  expect(identity.headers.get('vary')).toBe('Accept-Encoding')
  expect((await identity.json() as any).inbox).toHaveLength(20)

  const missing = await send(phone.token, { after: 0, wait: 0, protocol: 2 })
  expect(missing.headers.get('content-encoding')).toBeNull()

  // Only gzip is acceptable: gzip even below the threshold.
  const tiny = await send(machine.token, { after: 0, wait: 0, protocol: 2 }, { 'accept-encoding': 'gzip, identity;q=0' })
  expect(tiny.status).toBe(200)
  expect(tiny.headers.get('content-encoding')).toBe('gzip')
  expect(decoded(await rawBytes(tiny)).inbox).toHaveLength(0)
})

test('406 is returned before a batch has any side effect', async () => {
  const { db, device, send } = setup()
  const machine = device('machine', 'mac')
  const msg = { id: 'u1', type: 'agent_reply', session_id: 's1', body: { e2e: 2, from: PUB('A'), to: { [PUB('B')]: 'x' } } }
  const res = await send(machine.token, { after: 0, wait: 0, outbox: [msg] }, { 'accept-encoding': 'gzip;q=0, identity;q=0' })
  expect(res.status).toBe(406)
  expect(res.headers.get('content-encoding')).toBeNull()
  expect(res.headers.get('vary')).toBe('Accept-Encoding')
  expect(await res.json()).toMatchObject({ error: 'not acceptable' })
  expect((db.query('select count(*) n from messages where id = ?').get('u1') as any).n).toBe(0)
})

test('error responses stay identity even when gzip is offered', async () => {
  const { device, send } = setup()
  const machine = device('machine', 'mac')
  const res = await send(machine.token, '{not json', { 'accept-encoding': 'gzip, identity' })
  expect(res.status).toBe(400)
  expect(res.headers.get('content-encoding')).toBeNull()
})

test('a gzip upload is decoded after authentication and acknowledged once', async () => {
  const { db, device, send } = setup()
  const machine = device('machine', 'mac')
  const msg = { id: 'u1', type: 'agent_reply', session_id: 's1', body: { e2e: 2, from: PUB('A'), to: { [PUB('B')]: 'x' } } }
  const body = new Uint8Array(gzipSync(Buffer.from(JSON.stringify({ after: 0, wait: 0, protocol: 2, outbox: [msg] }))))

  const res = await send(machine.token, body, { 'content-encoding': 'gzip', 'accept-encoding': 'identity' })
  expect(res.status).toBe(200)
  expect(res.headers.get('content-encoding')).toBeNull()
  expect(res.headers.get('x-perch-sync-upload')).toBe('gzip-v1')
  expect((await res.json() as any).acked).toEqual(['u1'])
  expect((db.query('select count(*) n from messages where id = ?').get('u1') as any).n).toBe(1)

  // A duplicate upload is acknowledged without a second row.
  const again = await send(machine.token, body, { 'content-encoding': 'gzip', 'accept-encoding': 'identity' })
  expect((await again.json() as any).acked).toEqual(['u1'])
  expect((db.query('select count(*) n from messages where id = ?').get('u1') as any).n).toBe(1)
})

test('bad bearer tokens are rejected before a compressed body is inflated', async () => {
  const { db, device, send } = setup()
  const machine = device('machine', 'mac')
  void machine
  const body = new Uint8Array(gzipSync(Buffer.from(JSON.stringify({
    after: 0, outbox: [{ id: 'u1', type: 'agent_reply', session_id: 's1', body: {} }],
  }))))
  const res = await send('wrong-token', body, { 'content-encoding': 'gzip' })
  expect(res.status).toBe(401)
  expect((db.query('select count(*) n from messages where id = ?').get('u1') as any).n).toBe(0)
})

test('malformed, truncated, stacked and oversize gzip uploads fail without side effects', async () => {
  const { db, device, send } = setup()
  const machine = device('machine', 'mac')
  const valid = Buffer.from(JSON.stringify({
    after: 0, wait: 0, protocol: 2,
    outbox: [{ id: 'u1', type: 'agent_reply', session_id: 's1', body: { e2e: 2, from: PUB('A'), to: { [PUB('B')]: 'x' } } }],
  }))
  const gz = new Uint8Array(gzipSync(valid))
  const badCRC = gz.slice()
  badCRC[badCRC.length - 8] ^= 0xff

  let res = await send(machine.token, badCRC, { 'content-encoding': 'gzip' })
  expect(res.status).toBe(400)
  res = await send(machine.token, gz.subarray(0, gz.length - 4), { 'content-encoding': 'gzip' })
  expect(res.status).toBe(400)
  res = await send(machine.token, new Uint8Array(Buffer.concat([gz, gzipSync(Buffer.from('x'))])), { 'content-encoding': 'gzip' })
  expect(res.status).toBe(400)
  res = await send(machine.token, gz, { 'content-encoding': 'gzip, gzip' })
  expect(res.status).toBe(415)
  res = await send(machine.token, gz, { 'content-encoding': 'br' })
  expect(res.status).toBe(415)
  // Valid gzip, invalid UTF-8.
  res = await send(machine.token, new Uint8Array(gzipSync(Buffer.from([0xff, 0xfe, 0xfd]))), { 'content-encoding': 'gzip' })
  expect(res.status).toBe(400)

  const huge = new Uint8Array(gzipSync(Buffer.from(JSON.stringify({
    after: 0,
    outbox: [{ id: 'u2', type: 'agent_reply', session_id: 's1', body: { text: 'q'.repeat(5 * 1024 * 1024) } }],
  }))))
  res = await send(machine.token, huge, { 'content-encoding': 'gzip' })
  expect(res.status).toBe(413)

  expect((db.query('select count(*) n from messages').get() as any).n).toBe(0)
  const dev = db.query('select acked, served from devices where token_hash = ?').get(sha(machine.token)) as any
  expect(dev).toMatchObject({ acked: 0, served: 1000000 })
})

test('Bun fetch decodes a gzip response from an HTTP server', async () => {
  const payload = { inbox: [{ id: 'x' }], cursor: 1 }
  const plain = Buffer.from(JSON.stringify(payload))
  const gz = new Uint8Array(gzipSync(plain))
  const server = Bun.serve({ port: 0, fetch: () => new Response(gz, { headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' } }) })
  try {
    const res = await fetch(`http://localhost:${server.port}/v1/sync`, { method: 'POST', body: '{}', headers: { 'accept-encoding': 'gzip, identity' } })
    expect(res.headers.get('content-encoding')).toBe('gzip')
    expect(await res.json()).toEqual(payload)
  } finally {
    server.stop(true)
  }
})
