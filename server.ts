#!/usr/bin/env bun
// perch relay: forwards messages between laptops and phones and deletes them once delivered. It never runs agents.
// One relay is one owner's mailbox by default. Data is tenant-scoped, so running more than one
// owner on the same relay does not let their devices, messages or pushes mix.
//
//   bun server.ts                                run (PORT, PERCH_DB, PERCH_OWNER env)
//   bun server.ts pair machine [owner]           print a one-time laptop pairing code (10 min)
//   bun server.ts tenant                         print this relay's tenant id
//   bun server.ts devices                        list devices
//   bun server.ts revoke <device id>             revoke a device
//   bun server.ts account <add|list|passwd|bind|disable> ...   relay accounts (accounts.ts)
//   bun server.ts invite <create|list> ...                     invite-gated sign-up keys (accounts.ts)
//
// API (all JSON):
//   GET  /v1/version                       → { name, version, protocol, id }   public; no auth
//   POST /v1/pair  { code, name, pubkey, protocol? }  → { token, kind, device_id? }
//     laptops only; phones sign in (auth.ts). device_id appears for protocol 2+ clients.
//   POST /v1/sync  Authorization: Bearer <token>
//     body { after, cursor_token?, protocol?, outbox: Msg[], wait, pubkey }
//       → { acked, inbox: Msg[], cursor, cursor_token?, device_id?, relay_protocol?, machines? | phones? }
//     bodies are end-to-end encrypted (client/e2e.ts); machines/phones carry the peers' public keys
//     machines push up-messages and receive down-messages addressed to them;
//     phones push down-messages (each with `machine` and, when known, `machine_id`) and receive
//     every up-message. The relay normalizes both routing fields from its own device table.
//     `cursor_token` is "<relay id>:<device id>:<seq>"; a token from another relay or pairing is
//     rebased to that row's acknowledged position and never acks anything.
//   Sign-in, self-registration and phone-issued laptop codes: see auth.ts.
//
// ponytail: plain HTTP. Put it behind Tailscale or a TLS proxy (Caddy); never expose it bare.
// APNs notifications carry message metadata only; the relay never sees the encrypted body.
// Pushes go to Apple directly (APNS_* env) or through a push gateway (PUSH_GATEWAY, gateway.ts).
import { Database } from 'bun:sqlite'
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { isIPv4 } from 'node:net'
import { makePushSender, type PushSender } from './apns'
import { accountCli, authSchema, ensureDeviceId, HEAD, inviteCli, newDeviceId, sha, sweep } from './accounts'
import { authConfig, authRoutes, clientIp, type AuthConfig, type AuthDeps } from './auth'
import {
  acceptable, decodeUtf8, GzipDecodeError, identityJson, parseAcceptEncoding, parseContentEncoding,
  readBoundedBody, syncJsonResponse, ungzipSingleMember,
} from './compression'

// The relay's release version and wire protocol. Bump VERSION for every release; bump PROTOCOL
// when a phone or laptop needs a capability the previous protocol did not advertise. Old peers
// still talk to the relay; the number lets the app gate new features (for example terminal menus).
// 0.4.5 forwards the laptop's transient `update_progress` checkpoints to phones.
// 0.4.6 advertises protocol 6 so the laptop knows these checkpoints are acknowledged; older
// relays silently dropped them, which left the laptop retrying them forever.
// 0.4.7 forwards opt-in composer prediction controls; protocol 7 tells phones the relay knows
// the types, so an older relay is never sent a request it would drop without acknowledging.
// 0.4.8 forwards one-time composer draft transfer (`draft_write`/`draft_result`); protocol 8
// tells phones the relay accepts the types. Those rows expire within 60 seconds.
// 0.4.9 forwards per-chat approval automation (`set_auto_approve`/`auto_approve_result`);
// protocol 9 tells phones the relay accepts the types, so an older relay is never sent a
// control it would drop without acknowledging.
// 0.4.10 forwards per-session context usage (`session_context`); protocol 10 says the relay
// knows the type, so a phone can gate its display on it.
// 0.4.11 limits notifications to the same recipients as a targeted message.
export const VERSION = '0.4.12'
export const PROTOCOL = 10

type Msg = {
  id: string; type: string; session_id?: string | null; machine?: string; machine_id?: string; body?: unknown; ts?: string
  notify?: boolean; snapshot?: boolean; to?: string[]
  /// Set on agent_reply messages written between tool calls, so phones can silence just those
  /// pushes without losing the turn's final reply.
  partial?: boolean
  /// Per-phone opaque session tags; the relay compares the one for a recipient with that
  /// phone's muted list without learning which session it stands for.
  push_tags?: Record<string, string>
}

// What each side may send. Anything else is rejected: a phone can't forge agent replies, a laptop can't send prompts.
const UP = new Set(['session_start', 'session_end', 'agent_reply', 'needs_attention', 'delivered', 'delivery_failed', 'interrupted', 'command_result', 'activity', 'task_note', 'commands', 'compact', 'request_expired', 'decision_result', 'auto_approve_result', 'session_context', 'presence', 'user_prompt', 'update_result', 'update_progress', 'composer_prediction', 'draft_result', 'terminal_screen', 'turn', 'start_session_result', 'end_session_result', 'start_config', 'start_config_result'])
const DOWN = new Set(['prompt', 'command', 'decision', 'interrupt', 'presence', 'update', 'terminal', 'keys', 'start_session', 'end_session', 'get_start_config', 'set_start_config', 'prediction_request', 'prediction_cancel', 'draft_write', 'set_auto_approve'])
// One-time draft transfer rows are useful only inside the phone's short deadline. The relay
// sweeps them independently of the encrypted `expires_at` and never notifies for them.
const TRANSIENT_TYPES = new Set(['draft_write', 'draft_result'])
const TRANSIENT_TTL_MS = 60_000
const MAX_WAIT = 30
// ponytail: a device offline this long loses what was waiting for it; its laptop still has the transcript.
const UNDELIVERED_TTL = 7 * 24 * 3600 * 1000
// Superseded activities keep only their id until the sending machine is sure the relay acked it
// (the ack travels back in the same response); an hour covers a lost-response retry window.
const SUPERSEDED_TTL = 3600 * 1000
// X25519 public key, base64url. Bodies are end-to-end encrypted between devices; the relay only
// hands out these keys (so whoever runs it could swap them: compare fingerprints to be sure).
const pubkey = (k: unknown) => (typeof k === 'string' && /^[A-Za-z0-9_-]{43}$/.test(k) ? k : null)

/// A machine's direct endpoint: private IPv4 addresses only, at most eight.
export type DirectAddr = { host: string; network: 'lan' | 'tailscale' }
export function directHint(v: unknown): { port: number; addrs: DirectAddr[] } | null {
  if (!v || typeof v !== 'object') return null
  const port = Number((v as any).port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  const addrs: DirectAddr[] = []
  const seen = new Set<string>()
  for (const a of Array.isArray((v as any).addrs) ? (v as any).addrs : []) {
    const host = a?.host
    if (typeof host !== 'string' || !isIPv4(host)) continue
    const network: 'lan' | 'tailscale' | null =
      host.startsWith('10.') || host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host) ? 'lan'
      : /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host) ? 'tailscale'
      : null
    if (!network || a.network !== network || seen.has(host)) continue
    seen.add(host)
    addrs.push({ host, network })
    if (addrs.length === 8) break
  }
  return addrs.length ? { port, addrs } : null
}

const START_AGENTS = new Set(['claude', 'codex', 'agy'])
export type StartCapability = { enabled: true; agents: string[]; default_label?: string }
/// A machine's remote-start advertisement. Paths are not included: the phone fetches the full
/// config through an encrypted message when the user edits or previews it.
export function startCapability(v: unknown): StartCapability | null {
  if (!v || typeof v !== 'object') return null
  const agents = [...new Set(
    (Array.isArray((v as any).agents) ? (v as any).agents : [])
      .filter((a: unknown): a is string => typeof a === 'string' && START_AGENTS.has(a))
  )].slice(0, START_AGENTS.size)
  if ((v as any).enabled !== true || !agents.length) return null
  const rawLabel = (v as any).default_label
  const default_label = typeof rawLabel === 'string' && /^[A-Za-z0-9._ -]{1,64}$/.test(rawLabel)
    ? rawLabel
    : undefined
  return { enabled: true, agents, ...(default_label ? { default_label } : {}) }
}

/// The pre-salt derivation, kept only to migrate relays created before the per-relay salt.
export function legacyTenantFor(owner: string) {
  return createHash('sha256').update(`perch-tenant:${owner.trim().toLowerCase()}`).digest('hex').slice(0, 32)
}

/// A stable, non-secret namespace for one owner. Emails are normalized and keyed with this relay's
/// random salt, so the same address does not produce the same id on another relay.
export function tenantFor(owner: string, salt: string) {
  return createHmac('sha256', salt).update(`perch-tenant:${owner.trim().toLowerCase()}`).digest('hex').slice(0, 32)
}

function setting(db: Database, key: string): string | null {
  return (db.query(`select v from settings where k = ?`).get(key) as { v: string } | null)?.v ?? null
}

/// This relay's own tenant. The first `open` sets it from PERCH_OWNER, or generates a random one
/// when no owner is configured.
export function relayTenant(db: Database): string {
  const tenant = setting(db, 'owner_tenant')
  if (!tenant) throw new Error('relay tenant is not initialized')
  return tenant
}

export function relaySalt(db: Database): string {
  const salt = setting(db, 'tenant_salt')
  if (!salt) throw new Error('relay salt is not initialized')
  return salt
}

/// A stable public identity for this relay. It survives restarts and database copies, and changes
/// when the relay's tenant salt changes.
export function relayId(db: Database): string {
  return createHash('sha256').update(`perch-relay-id:${relaySalt(db)}`).digest('hex').slice(0, 32)
}

/// A cursor is only meaningful for the relay and device row that issued it. A token from either
/// somewhere else is rebased rather than trusted; a malformed token is treated as absent.
export function parseCursorToken(token: unknown, relay: string, device: string): { seq: number } | 'foreign' | null {
  if (typeof token !== 'string') return null
  const m = /^([0-9a-f]{32}):(dev_[0-9a-f]{32}):(\d{1,16})$/.exec(token)
  if (!m) return null
  if (m[1] !== relay || m[2] !== device) return 'foreign'
  const seq = Number(m[3])
  return Number.isSafeInteger(seq) ? { seq } : null
}

export const cursorToken = (relay: string, device: string, seq: number) => `${relay}:${device}:${seq}`

export function open(path: string, opts: { owner?: string; salt?: string } = {}) {
  const db = new Database(path)
  db.exec(`
    pragma journal_mode = wal;
    pragma secure_delete = on;
    create table if not exists devices (id integer primary key, kind text, name text, token_hash text unique, last_seen text, revoked integer default 0, tenant_id text not null);
    create table if not exists codes (code_hash text primary key, kind text, expires integer, tenant_id text not null);
    create table if not exists messages (seq integer primary key autoincrement, id text, machine text, dir text, json text, tenant_id text not null, created integer, unique(tenant_id, id));
    create table if not exists superseded (tenant_id text not null, id text not null, created integer not null, primary key (tenant_id, id));
    create table if not exists settings (k text primary key, v text);`)
  authSchema(db)
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'pubkey'`).get()) db.exec('alter table devices add column pubkey text')
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'push_token'`).get()) db.exec('alter table devices add column push_token text')
  // JSON list of message types the phone switched off in its notification settings.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'push_off'`).get()) db.exec(`alter table devices add column push_off text not null default '[]'`)
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'push_mute'`).get()) db.exec(`alter table devices add column push_mute text not null default '[]'`)
  // JSON list of per-session tags whose chats show intermediate replies; null means "not sent"
  // (an older phone), so partial pushes keep their previous behavior.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'push_allow_partial'`).get()) db.exec('alter table devices add column push_allow_partial text')
  // A machine's advertised direct endpoint, as JSON { port, addrs }.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'direct'`).get()) db.exec('alter table devices add column direct text')
  // A machine's remote-start capability, as JSON { enabled, agents, default_label? }.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'session_start'`).get()) db.exec('alter table devices add column session_start text')
  // Pre-tenant relays get an empty column first; the migration below fills it with the owner tenant.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'tenant_id'`).get()) db.exec("alter table devices add column tenant_id text not null default ''")
  if (!db.query(`select 1 from pragma_table_info('codes') where name = 'tenant_id'`).get()) db.exec("alter table codes add column tenant_id text not null default ''")
  if (!db.query(`select 1 from pragma_table_info('messages') where name = 'tenant_id'`).get()) db.exec("alter table messages add column tenant_id text not null default ''")
  // The relay only forwards: a message is deleted once delivered. `acked` is the highest seq the
  // device has confirmed (the `after` it sends); `created` lets undeliverable messages expire.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'acked'`).get()) db.exec('alter table devices add column acked integer not null default 0')
  // The highest seq the relay has handed this device. An `after` beyond it acks nothing: a device
  // can only confirm what it was actually sent (notification buttons send a huge `after`).
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'served'`).get()) {
    db.exec('alter table devices add column served integer not null default 0')
    db.exec('update devices set served = acked')
  }
  // The newest end-to-end format the device reads (client/e2e.ts); senders pick per recipient.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'e2e'`).get()) db.exec('alter table devices add column e2e integer not null default 1')
  // A laptop's reported client version and wire protocol, so phones can show it and flag old ones.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'version'`).get()) db.exec('alter table devices add column version text')
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'protocol'`).get()) db.exec('alter table devices add column protocol integer')
  // The laptop's latest check of its own update source: { available, latest, checked }.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'client_update'`).get()) db.exec('alter table devices add column client_update text')
  // A phone that can drop the laptop's echo of its own prompt advertises it. The laptop echoes
  // only to those phones, so an older app that cannot open the echo shows no second bubble.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'phone_echo'`).get()) db.exec('alter table devices add column phone_echo integer not null default 0')
  if (!db.query(`select 1 from pragma_table_info('messages') where name = 'created'`).get()) {
    db.exec('alter table messages add column created integer')
    db.run('update messages set created = ?', [Date.now()])
  }

  const owner = (opts.owner ?? process.env.PERCH_OWNER ?? '').trim()
  const providedSalt = (opts.salt ?? process.env.PERCH_TENANT_SALT ?? '').trim()
  let salt = setting(db, 'tenant_salt')
  if (!salt) {
    salt = providedSalt || randomBytes(32).toString('hex')
    db.run(`insert or ignore into settings (k, v) values ('tenant_salt', ?)`, [salt])
    salt = relaySalt(db) // another process may have won the insert
  } else if (providedSalt && providedSalt !== salt) {
    console.warn('perch: keeping the stored tenant salt; PERCH_TENANT_SALT differs')
  }

  const derived = owner ? tenantFor(owner, salt) : undefined
  let tenant = setting(db, 'owner_tenant')
  if (!tenant) {
    tenant = derived ?? randomBytes(16).toString('hex')
    db.run(`insert or ignore into settings (k, v) values ('owner_tenant', ?)`, [tenant])
    tenant = relayTenant(db)
  } else if (derived && derived !== tenant) {
    const legacy = legacyTenantFor(owner)
    if (tenant === legacy) {
      // Relays created before the salt: keep their data, move it to the salted id.
      for (const table of ['devices', 'codes', 'messages']) {
        db.run(`update ${table} set tenant_id = ? where tenant_id = ?`, [derived, legacy])
      }
      db.run(`update settings set v = ? where k = 'owner_tenant'`, [derived])
      tenant = derived
    } else {
      console.warn(`perch: keeping existing tenant ${tenant}; PERCH_OWNER would derive ${derived}`)
    }
  }
  // One-time migration from the pre-tenant relay.
  for (const table of ['devices', 'codes', 'messages']) {
    db.run(`update ${table} set tenant_id = ? where tenant_id = ''`, [tenant])
  }
  // Message ids are unique per tenant, not relay-wide: another tenant's id can never shadow yours.
  const schema = (db.query(`select sql from sqlite_master where name = 'messages'`).get() as any).sql as string
  if (!schema.includes('unique(tenant_id, id)')) {
    db.transaction(() => {
      const next = (db.query(`select seq from sqlite_sequence where name = 'messages'`).get() as any)?.seq ?? 0
      db.exec(`
        create table messages_v2 (seq integer primary key autoincrement, id text, machine text, dir text, json text, tenant_id text not null, created integer, unique(tenant_id, id));
        insert into messages_v2 (seq, id, machine, dir, json, tenant_id, created) select seq, id, machine, dir, json, tenant_id, created from messages;
        drop table messages;
        alter table messages_v2 rename to messages;`)
      // Keep counting from where the old table was: devices hold cursors into it.
      db.run(`delete from sqlite_sequence where name = 'messages'`)
      db.run(`insert into sqlite_sequence (name, seq) values ('messages', ?)`, [next])
    })()
  }
  db.exec(`
    create index if not exists messages_tenant_seq on messages (tenant_id, dir, seq);
    create index if not exists messages_tenant_machine_seq on messages (tenant_id, dir, machine, seq);
    -- Superseded activity cleanup looks up the same machine/session's older activity rows.
    create index if not exists messages_up_activity
      on messages (tenant_id, machine, json_extract(json, '$.session_id'), seq)
      where dir = 'up' and json_extract(json, '$.type') = 'activity';
    -- The transient draft sweep runs on a timer; without this it full-scans every message row.
    create index if not exists messages_transient_created
      on messages (created)
      where json_extract(json, '$.type') in ('draft_write', 'draft_result');`)
  // A per-pairing identity. The name stays a display label; routing, revoke and cursors index this
  // id, so a re-pair under the same name is a different device. Backfill old rows once, then
  // rewrite stored messages from names to ids.
  if (!db.query(`select 1 from pragma_table_info('devices') where name = 'device_id'`).get()) db.exec('alter table devices add column device_id text')
  if (!setting(db, 'device_ids_v1')) {
    db.transaction(() => {
      for (const row of db.query('select id from devices where device_id is null or device_id = ?').all('') as { id: number }[]) {
        db.run('update devices set device_id = ? where id = ?', [newDeviceId(), row.id])
      }
      db.exec('create unique index if not exists devices_tenant_device on devices (tenant_id, device_id)')
      // Resolve a stored machine name to the row that would receive it today: an active row first,
      // then the newest revoked one. Names with no row are left alone.
      const resolve = db.query(`select device_id from devices where tenant_id = ? and kind = 'machine' and name = ? order by revoked asc, id desc limit 1`)
      for (const m of db.query('select seq, tenant_id, machine, json from messages').all() as any[]) {
        if (typeof m.machine !== 'string' || !m.machine || m.machine.startsWith('dev_')) continue
        const hit = resolve.get(m.tenant_id, m.machine) as { device_id: string } | null
        if (!hit?.device_id) continue
        let json = m.json
        try { json = JSON.stringify({ ...JSON.parse(m.json), machine_id: hit.device_id }) } catch {}
        db.run('update messages set machine = ?, json = ? where seq = ?', [hit.device_id, json, m.seq])
      }
      db.run(`insert into settings (k, v) values ('device_ids_v1', '1')`)
    })()
  }
  // One-time draft controls never linger across a restart even if no phone reconnects.
  db.run(
    `delete from messages where created < ? and json_extract(json, '$.type') in ('draft_write', 'draft_result')`,
    [Date.now() - TRANSIENT_TTL_MS],
  )
  return db
}

export function pairCode(db: Database, owner?: string) {
  const code = randomBytes(16).toString('base64url')
  // An explicit owner creates a code for that tenant; otherwise use the relay's own tenant.
  const tenant = owner?.trim() ? tenantFor(owner, relaySalt(db)) : relayTenant(db)
  db.run('insert into codes (code_hash, kind, expires, tenant_id) values (?, ?, ?, ?)',
    [sha(code), 'machine', Date.now() + 10 * 60_000, tenant])
  return code
}

/// The notification is metadata-only: bodies are end-to-end encrypted, so the relay can say what
/// kind of event happened and which session, but never what it says.
const PUSH_TYPES = new Set([
  'needs_attention', 'agent_reply', 'agent_reply_partial', 'task_note', 'compact', 'delivery_failed',
])

export function pushPayload(m: Msg) {
  if (m.snapshot) return null // replayed state for a new phone, not a new event
  const alert = pushAlert(m)
  if (!alert) return null
  // Each push is its own notification; thread-id stacks a session's notifications together
  // instead of a collapse id replacing the previous one.
  const thread = `${m.machine ?? ''}:${m.session_id ?? ''}`
  return {
    aps: { alert, sound: 'default', 'thread-id': thread },
    type: m.type, session_id: m.session_id ?? null, machine: m.machine ?? null,
    ...(m.machine_id ? { machine_id: m.machine_id } : {}),
  }
}

/// Adds the preview the machine sealed for this phone, if any. The relay can't read it; the phone's
/// notification extension opens it (mutable-content) and shows as much as the user chose.
function withPreview(payload: ReturnType<typeof pushPayload> & {}, m: Msg, phone: string | null) {
  const p = (m as any).preview
  const sealed = phone && (p?.e2e === 1 || p?.e2e === 2) && typeof p.from === 'string' ? p.to?.[phone] : undefined
  if (typeof sealed !== 'string' || sealed.length > 2000) return payload // APNs payloads stop at 4 KB
  // e2e 2 previews also carry the session id, which the extension uses for grouping and tapping.
  return { ...payload, aps: { ...payload.aps, 'mutable-content': 1 }, id: m.id, from: p.from, preview: sealed, ...(p.e2e === 2 ? { e2e: 2 } : {}) }
}

function pushAlert(m: Msg): { title: string; body: string } | null {
  const machine = m.machine ?? 'your laptop'
  if (m.type === 'needs_attention') return { title: 'Approval needed', body: `A session on ${machine} needs your answer.` }
  if (!m.notify) return null
  switch (m.type) {
    case 'agent_reply': return { title: 'New reply', body: `The agent replied on ${machine}.` }
    case 'task_note': return { title: 'Background task finished', body: `A background task finished on ${machine}.` }
    case 'compact': return { title: 'Context compacted', body: `This session was compacted on ${machine}.` }
    case 'delivery_failed': return { title: 'Message not delivered', body: 'Open Perch to see what happened.' }
    default: return null
  }
}

export function app(db: Database, push?: PushSender, auth: AuthConfig = authConfig({}), authDeps: AuthDeps = {}) {
  type Waiter = { tenant: string; kind: string; deviceId: string; done: () => void }
  const waiting = new Set<Waiter>()
  // Wake only the devices whose next sync can see the change: phones for a message from a laptop,
  // the addressed laptop for a message from a phone, and a whole tenant when its device list
  // changed (a newly paired phone needs the laptop's live snapshot right away).
  const wake = (tenant: string, dir?: 'up' | 'down', deviceId?: string) => {
    for (const w of [...waiting]) {
      if (w.tenant !== tenant) continue
      if (dir === 'up' && w.kind !== 'phone') continue
      if (dir === 'down' && (w.kind !== 'machine' || (deviceId != null && w.deviceId !== deviceId))) continue
      w.done()
    }
  }
  const bad = (status: number, error: string) => Response.json({ error }, { status })
  const authHandler = authRoutes(db, auth, { wake, ...authDeps })

  // A superseded activity is deleted to keep the relay backlog flat, but its id is remembered
  // briefly: a machine whose ack was lost retries the same row, and that retry must not resurrect
  // an activity the newer one already replaced.
  const isSuperseded = db.query('select 1 from superseded where tenant_id = ? and id = ?')
  const deleteSupersededActivities = db.query(
    `delete from messages where tenant_id = ? and dir = 'up' and machine = ? and seq < ?
       and json_extract(json, '$.type') = 'activity' and json_extract(json, '$.session_id') = ?
     returning id`,
  )
  const addSuperseded = db.query('insert or ignore into superseded (tenant_id, id, created) values (?, ?, ?)')

  const notifyPhones = (m: Msg, tenant: string) => {
    if (!push) return
    const payload = pushPayload(m)
    if (!payload) return
    const tokens = db.query(
      `select id, push_token, push_off, push_mute, push_allow_partial, pubkey from devices where kind = 'phone' and not revoked and tenant_id = ? and push_token is not null`,
    ).all(tenant) as {
      id: number; push_token: string; push_off: string; push_mute: string
      push_allow_partial: string | null; pubkey: string | null
    }[]
    for (const t of tokens) {
      // A desktop approval can belong to one phone. Other devices must not receive
      // even a generic alert for a card they cannot open or answer.
      if (Array.isArray(m.to) && m.to.length && (!t.pubkey || !m.to.includes(t.pubkey))) continue
      const off = JSON.parse(t.push_off || '[]') as string[]
      if (off.includes(m.type)) continue // switched off on that phone
      // The tag belongs to this phone alone; another phone's mute list cannot match it.
      const tag = t.pubkey ? m.push_tags?.[t.pubkey] : undefined
      if (typeof tag === 'string' && (JSON.parse(t.push_mute || '[]') as string[]).includes(tag)) continue
      // The between-tool replies of a turn share agent_reply's type; their own switch silences
      // just them while the turn's final reply still notifies.
      if (m.type === 'agent_reply' && m.partial === true) {
        if (off.includes('agent_reply_partial')) continue
        // Chats hiding intermediate replies do not push them, even though the phone's switch keeps
        // its stored value. An absent list means the phone has not reported yet.
        if (t.push_allow_partial != null) {
          const allow = JSON.parse(t.push_allow_partial) as string[]
          if (typeof tag !== 'string' || !allow.includes(tag)) continue
        }
      }
      void push(t.push_token, withPreview(payload, m, t.pubkey)).then((r) => {
        if (r.status !== 200) console.error(`apns ${m.type} -> phone ${t.id}: ${r.status} ${r.reason ?? ''}`)
        // The phone reinstalled or revoked push access: stop trying this token.
        if (r.status === 410 || (r.status === 400 && r.reason === 'BadDeviceToken')) {
          db.run('update devices set push_token = null where id = ?', [t.id])
        }
      }).catch(() => {})
    }
  }

  const valid = (m: any, allowed: Set<string>) =>
    m && typeof m.id === 'string' && m.id.length <= 64 && allowed.has(m.type) &&
    (m.session_id == null || typeof m.session_id === 'string')

  // The caller clamps `after` to the device's own [acked, served] window: a fresh device starts at
  // its acknowledged position instead of replaying the retained backlog, and a cursor from ahead
  // of what this row was served can't suppress delivery.
  const inboxFor = (dev: any, after: number, tenant: string): Msg[] =>
    (dev.kind === 'machine'
      ? db.query(`select seq, json, created from messages where tenant_id = ? and dir = 'down' and machine = ? and seq > ? order by seq limit 500`).all(tenant, dev.device_id, after)
      : db.query(`select seq, json, created from messages where tenant_id = ? and dir = 'up' and seq > ? order by seq limit 500`).all(tenant, after)
    )
      .map((r: any) => ({ ...JSON.parse(r.json), seq: r.seq, created: Number(r.created) || 0 }))
      // A stale draft row never authorizes work, even if its sweep has not run yet.
      .filter((m: any) => !TRANSIENT_TYPES.has(m.type) || m.created >= Date.now() - TRANSIENT_TTL_MS)
      .map(({ created: _created, ...m }: any) => m)

  const sweepTransient = () => db.run(
    `delete from messages where created < ? and json_extract(json, '$.type') in ('draft_write', 'draft_result')`,
    [Date.now() - TRANSIENT_TTL_MS],
  )
  // Time, not a cursor, bounds undelivered mail: a phone that is deleted or offline must not pin
  // its backlog forever. The sync path still sweeps on an advancing cursor; this timer does it
  // even when every remaining device is idle.
  const sweepUndelivered = () => {
    db.run('delete from messages where created < ?', [Date.now() - UNDELIVERED_TTL])
    db.run('delete from superseded where created < ?', [Date.now() - SUPERSEDED_TTL])
  }
  // Unreferenced so they never keep a short-lived process (or a test) alive.
  const sweepTimer = setInterval(() => { try { sweepTransient() } catch {} }, TRANSIENT_TTL_MS)
  sweepTimer.unref?.()
  // Hourly is enough for a seven-day retention rule and keeps a large mailbox off the per-minute path.
  const undeliveredTimer = setInterval(() => { try { sweepUndelivered() } catch {} }, 3_600_000)
  undeliveredTimer.unref?.()

  const MAX_SYNC_BODY = 5 * 1024 * 1024

  /// One `/v1/sync` request. The raw body is read with a hard bound, the bearer token is checked
  /// before any gzip body is inflated, and decoding plus negotiation finish before any database
  /// write. A failed decode can never acknowledge a row, move a cursor or change a push token.
  const handleSync = async (req: Request): Promise<Response> => {
    const wire = await readBoundedBody(req, MAX_SYNC_BODY)
    if (!wire.ok) return bad(wire.status, wire.status === 413 ? 'too large' : 'bad body')

    const token = req.headers.get('authorization')?.replace(/^Bearer /, '') ?? ''
    // Session and handoff credentials are never device tokens; legacy unprefixed tokens are.
    const dev = /^p(ses|auth)_/.test(token) ? null : db.query('select * from devices where token_hash = ? and not revoked').get(sha(token)) as any
    if (!dev) return bad(401, 'unauthorized')

    const encoding = parseContentEncoding(req.headers.get('content-encoding'))
    if (encoding === 'unsupported') return bad(415, 'unsupported content encoding')
    let raw = wire.bytes
    if (encoding === 'gzip') {
      try {
        raw = ungzipSingleMember(raw, MAX_SYNC_BODY)
      } catch (e) {
        if (e instanceof GzipDecodeError) return bad(e.status, e.status === 413 ? 'too large' : 'bad gzip')
        return bad(400, 'bad gzip')
      }
    }
    const text = decodeUtf8(raw)
    if (text === null) return bad(400, 'bad json')
    let body: any
    try { body = JSON.parse(text) } catch { return bad(400, 'bad json') }
    if (body == null || typeof body !== 'object') return bad(400, 'bad json')

    const accept = parseAcceptEncoding(req.headers.get('accept-encoding'))
    // Nothing acceptable: refuse before touching push tokens, cursors or the outbox.
    if (!acceptable(accept)) return identityJson({ error: 'not acceptable' }, 406)

    db.run('update devices set last_seen = ? where id = ?', [new Date().toISOString(), dev.id])
    // Expire stale draft controls on every sync, including when no phone acknowledged them.
    // Stale draft rows are filtered on read. The sweep is cheap because
    // `messages_transient_created` indexes exactly this predicate; the timer also covers
    // devices that stop polling.
    sweepTransient()
    // The phone's APNs token changes on reinstall; the latest one wins.
    if (dev.kind === 'phone' && typeof body.push_token === 'string' &&
        /^[A-Fa-f0-9]{32,256}$/.test(body.push_token) && body.push_token !== dev.push_token) {
      db.run('update devices set push_token = ? where id = ?', [body.push_token, dev.id])
    }
    if (dev.kind === 'phone' && Array.isArray(body.push_off)) {
      const off = JSON.stringify([...new Set(body.push_off.filter((t: unknown) => typeof t === 'string' && PUSH_TYPES.has(t)))].sort())
      if (off !== dev.push_off) db.run('update devices set push_off = ? where id = ?', [off, dev.id])
    }
    if (dev.kind === 'phone' && Array.isArray(body.push_allow_partial)) {
      // The per-chat tags whose intermediate replies should notify; [] allows none.
      const allowed = body.push_allow_partial
        .filter((t: unknown) => typeof t === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(t))
        .slice(0, 500)
      const next = JSON.stringify([...new Set<string>(allowed)].sort())
      if (next !== dev.push_allow_partial) db.run('update devices set push_allow_partial = ? where id = ?', [next, dev.id])
    }
    if (dev.kind === 'phone' && Array.isArray(body.push_mute)) {
      // Opaque per-session tags: only shape and count are checkable here.
      const muted = body.push_mute
        .filter((t: unknown) => typeof t === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(t))
        .slice(0, 500)
      const next = JSON.stringify([...new Set<string>(muted)].sort())
      if (next !== dev.push_mute) db.run('update devices set push_mute = ? where id = ?', [next, dev.id])
    }
    if ((body.e2e === 1 || body.e2e === 2) && body.e2e !== dev.e2e) db.run('update devices set e2e = ? where id = ?', [body.e2e, dev.id])
    // Phones that dedupe the laptop's prompt echo say so; anything else leaves the row alone.
    // Machines cannot set it: the flag describes the phone's own reading of the echo.
    if (dev.kind === 'phone' && (body.phone_echo === 1 || body.phone_echo === true) && dev.phone_echo !== 1)
      db.run('update devices set phone_echo = 1 where id = ?', [dev.id])
    // A laptop's version is informational; its protocol is what the app compares. Keep the last
    // valid values when an older client omits them or sends something malformed.
    if (dev.kind === 'machine') {
      const version = typeof body.version === 'string' && /^[0-9A-Za-z._+-]{1,32}$/.test(body.version) ? body.version : null
      if (version !== null && version !== dev.version) db.run('update devices set version = ? where id = ?', [version, dev.id])
      const protocol = Number.isInteger(body.protocol) && body.protocol >= 0 && body.protocol <= 1_000_000 ? body.protocol : null
      if (protocol !== null && protocol !== dev.protocol) db.run('update devices set protocol = ? where id = ?', [protocol, dev.id])
      // The laptop's own check for a newer client; malformed values are ignored.
      const update = body.update
      if (update && typeof update === 'object') {
        const available = update.available === true
        const latest = typeof update.latest === 'string' && /^[0-9A-Za-z._+-]{1,40}$/.test(update.latest) ? update.latest : null
        const checked = Number.isFinite(update.checked) ? Math.floor(update.checked) : Date.now()
        const json = JSON.stringify({ available, latest, checked })
        if (json !== dev.client_update) db.run('update devices set client_update = ? where id = ?', [json, dev.id])
      }
    }
    if (dev.kind === 'machine' && body.direct !== undefined) {
      const hint = body.direct === null ? null : directHint(body.direct)
      const json = hint ? JSON.stringify(hint) : null
      if (json !== dev.direct) db.run('update devices set direct = ? where id = ?', [json, dev.id])
    }
    if (dev.kind === 'machine' && body.session_start !== undefined) {
      const cap = startCapability(body.session_start)
      const json = cap ? JSON.stringify(cap) : null
      if (json !== dev.session_start) db.run('update devices set session_start = ? where id = ?', [json, dev.id])
    }

    const tenant = dev.tenant_id || relayTenant(db)
    const device = ensureDeviceId(db, dev)
    const relay = relayId(db)
    // New wire fields are capability-gated so old clients (and the frozen compatibility
    // fixtures) keep their exact response shape.
    const modern = Number(body.protocol) >= 2
    const outbox: any[] = Array.isArray(body.outbox) ? body.outbox.slice(0, 500) : []
    const acked: string[] = []
    // A phone addresses one exact pairing. An id that does not resolve is dropped, never
    // retried by the name: a re-paired machine under the same name must not inherit messages.
    const targetById = db.query(`select device_id, name from devices where kind = 'machine' and device_id = ? and tenant_id = ? and not revoked`)
    const targetByName = db.query(`select device_id, name from devices where kind = 'machine' and name = ? and tenant_id = ? and not revoked`)
    for (const m of outbox) {
      if (dev.kind === 'machine') {
        if (!valid(m, UP)) continue
        const stored = { ...m, machine: dev.name, ...(modern ? { machine_id: device } : {}) }
        const tombstoned = m.type === 'activity' && Boolean(isSuperseded.get(tenant, m.id))
        const result = tombstoned
          ? { changes: 0, lastInsertRowid: 0 }
          : db.run(`insert or ignore into messages (id, machine, dir, json, tenant_id, created) values (?, ?, 'up', ?, ?, ?)`, [m.id, device, JSON.stringify(stored), tenant, Date.now()])
        const fresh = result.changes
        if (fresh) {
          // Activities are one-line progress markers. A newer tool starting means the previous
          // one is done, so its undelivered activity is obsolete: keep only the latest per
          // session instead of replaying a backlog to phones that were away.
          if (m.type === 'activity' && typeof m.session_id === 'string') {
            const stale = deleteSupersededActivities.all(
              tenant, device, Number(result.lastInsertRowid), m.session_id,
            ) as { id: string }[]
            const now = Date.now()
            for (const row of stale) addSuperseded.run(tenant, row.id, now)
          }
          notifyPhones(stored, tenant)
          wake(tenant, 'up')
        }
      } else {
        if (!valid(m, DOWN)) continue
        let target: { device_id: string; name: string } | null = null
        if (m.machine_id != null) {
          if (typeof m.machine_id !== 'string') continue
          target = targetById.get(m.machine_id, tenant) as any
        } else if (typeof m.machine === 'string') {
          target = targetByName.get(m.machine, tenant) as any
        }
        if (!target) continue
        const stored = { ...m, machine: target.name, machine_id: target.device_id }
        const fresh = db.run(`insert or ignore into messages (id, machine, dir, json, tenant_id, created) values (?, ?, 'down', ?, ?, ?)`, [m.id, target.device_id, JSON.stringify(stored), tenant, Date.now()]).changes
        if (fresh) wake(tenant, 'down', target.device_id)
      }
      acked.push(m.id) // duplicates are acked too: the sender can forget them
    }

    // A cursor token from this relay and this device row is authoritative. A token from
    // somewhere else is rebased to the row's acknowledged position and never acks anything;
    // a malformed or absent token falls back to the legacy numeric `after`.
    const ackedBefore = Number(dev.acked) || 0
    const servedBefore = Number(dev.served) || 0
    const rawAfter = Number(body.after) || 0
    const cursorTok = parseCursorToken(body.cursor_token, relay, device)
    const trusted = cursorTok !== 'foreign'
    const after = cursorTok && cursorTok !== 'foreign' ? cursorTok.seq : rawAfter
    if (trusted && after > ackedBefore && after <= servedBefore) {
      db.run('update devices set acked = ? where id = ?', [after, dev.id])
      if (dev.kind === 'machine') db.run(`delete from messages where tenant_id = ? and dir = 'down' and machine = ? and seq <= ?`, [tenant, device, after])
      else db.run(`delete from messages where tenant_id = ? and dir = 'up' and seq <= (select min(acked) from devices where tenant_id = ? and kind = 'phone' and not revoked)`, [tenant, tenant])
      sweepUndelivered()
    }
    // Both kinds start inside their own acknowledged/served window: a fresh device doesn't
    // replay the retained backlog, and a cursor from ahead of what this row was served can't
    // suppress delivery.
    const start = Math.max(ackedBefore, Math.min(cursorTok === 'foreign' ? ackedBefore : after, servedBefore))
    let inbox = inboxFor(dev, start, tenant)
    const wait = Math.min(Number(body.wait) || 0, MAX_WAIT)
    if (!inbox.length && wait > 0) {
      await new Promise<void>((resolve) => {
        const waiter: Waiter = { tenant, kind: dev.kind, deviceId: device, done: () => {} }
        const done = () => { clearTimeout(timer); waiting.delete(waiter); resolve() }
        const timer = setTimeout(done, wait * 1000)
        waiter.done = done
        waiting.add(waiter)
        req.signal.addEventListener('abort', done)
      })
      inbox = inboxFor(dev, start, tenant)
    }
    const cursor = inbox.length ? inbox[inbox.length - 1].seq! : start
    if (inbox.length && cursor > servedBefore) db.run('update devices set served = ? where id = ?', [cursor, dev.id])
    const res: any = { acked, inbox, cursor }
    // A protocol-6 laptop learns that `turn` will be accepted. Gated so old clients and the
    // frozen compatibility fixture keep their exact response shape.
    if (Number(body.protocol) >= 6) res.relay_protocol = PROTOCOL
    if (modern) {
      res.device_id = device
      res.cursor_token = cursorToken(relay, device, cursor)
    }
    // `e2e` appears only for devices that read the newer format, so older peers see no change.
    const format = ({ e2e, ...d }: any) => (e2e >= 2 ? { ...d, e2e } : d)
    const phoneList = () => (db.query(`select name, pubkey, e2e, device_id, phone_echo from devices where kind = 'phone' and not revoked and tenant_id = ? order by name`).all(tenant) as any[])
      .map((p) => {
        const out: any = format(p)
        if (!modern) delete out.device_id
        // The flag appears only to protocol-7 clients, which gate the echo on it: older
        // clients and the frozen compatibility fixture keep their exact response shape.
        if (!(Number(body.protocol) >= 7)) delete out.phone_echo
        return out
      })
    if (dev.kind === 'phone') {
      res.machines = (db.query(`select name, last_seen, pubkey, direct, e2e, version, protocol, device_id, client_update, session_start from devices where kind = 'machine' and not revoked and tenant_id = ? order by name`).all(tenant) as any[])
        .map((m) => {
          // A corrupt stored hint or update check must not break every phone sync.
          let direct = null
          try { direct = m.direct ? JSON.parse(m.direct) : null } catch {}
          let update = null
          try { update = m.client_update ? JSON.parse(m.client_update) : null } catch {}
          const { client_update, session_start: storedStart, ...rest } = m
          // Version/update fields appear only once the laptop reported them, so older peers
          // and frozen compatibility fixtures see the same payload as before.
          const out: any = format({ ...rest, direct, ...(update ? { update } : {}) })
          let start = null
          try { start = storedStart ? JSON.parse(storedStart) : null } catch {}
          if (start && Number(m.protocol) >= 8) out.session_start = start
          if (m.version == null) delete out.version
          if (m.protocol == null) delete out.protocol
          if (!modern) {
            delete out.device_id
            delete out.update
          }
          return out
        })
      // The phone can show the account's other phones. Modern gate keeps old payloads frozen.
      if (modern) res.phones = phoneList()
    } else {
      res.phones = phoneList()
    }
    // The upload capability is authenticated by this successful sync response, not by a
    // generic proxy header. A relay that does not send it receives identity uploads.
    return syncJsonResponse(JSON.stringify(res), accept, { 'x-perch-sync-upload': 'gzip-v1' })
  }

  return {
    maxRequestBodySize: 5 * 1024 * 1024,
    idleTimeout: MAX_WAIT + 10,
    async fetch(req: Request, server?: { requestIP(req: Request): { address: string } | null }) {
      const path = new URL(req.url).pathname
      if (path.startsWith('/v1/auth/') || path === '/v1/devices' || path === '/v1/devices/link' || path === '/v1/devices/revoke' || path === '/v1/pair/machine' || path === '/v1/unpair')
        return authHandler(req, clientIp(server?.requestIP(req)?.address, req.headers.get('x-real-ip')))
      if (path === '/v1/version') {
        if (req.method !== 'GET') return bad(405, 'GET only')
        return Response.json({ name: 'perch-relay', version: VERSION, protocol: PROTOCOL, id: relayId(db) })
      }
      if (req.method !== 'POST') return bad(405, 'POST only')
      // Sync reads its own bounded body: it must authenticate before inflating and must not be
      // parsed by the generic JSON reader. Other routes keep their existing parser.
      if (path === '/v1/sync') return handleSync(req)
      let body: any
      try { body = await req.json() } catch { return bad(400, 'bad json') }

      if (path === '/v1/pair') {
        const row = db.query('select kind, expires, tenant_id from codes where code_hash = ?').get(sha(String(body.code))) as any
        db.run('delete from codes where code_hash = ? or expires < ?', [sha(String(body.code)), Date.now()]) // single use
        sweep(db)
        // Codes minted for phones before sign-in existed are refused: phones sign in now.
        if (!row || row.expires < Date.now() || row.kind !== 'machine') return bad(403, 'invalid or expired code')
        const name = String(body.name ?? '').slice(0, 64)
        if (!name) return bad(400, 'name required')
        if (!pubkey(body.pubkey)) return bad(400, 'pubkey required')
        const tenant = row.tenant_id || relayTenant(db)
        if (db.query(`select 1 from devices where kind = 'machine' and name = ? and tenant_id = ? and not revoked`).get(name, tenant))
          return bad(409, 'machine name taken')
        if ((db.query(`select count(*) as n from devices where kind = 'machine' and tenant_id = ? and not revoked`).get(tenant) as any).n >= 20)
          return bad(409, 'too many machines; revoke one with `perch revoke`')
        const token = randomBytes(32).toString('base64url')
        const deviceId = newDeviceId()
        db.run(`insert into devices (kind, name, token_hash, pubkey, tenant_id, acked, served, device_id) values ('machine', ?, ?, ?, ?, (${HEAD}), (${HEAD}), ?)`, [name, sha(token), pubkey(body.pubkey), tenant, deviceId])
        wake(tenant) // e.g. a laptop learns about a new phone now, not on its next 25s poll
        // The id is a new wire field: only clients that asked for the new protocol see it, so the
        // frozen pre-accounts pair body keeps its exact shape.
        return Response.json({ token, kind: 'machine', ...(Number(body.protocol) >= 2 ? { device_id: deviceId } : {}) })
      }

      return bad(404, 'not found')
    },
  }
}

if (import.meta.main) {
  const db = open(process.env.PERCH_DB ?? 'perch-server.db')
  const [cmd, arg, owner] = process.argv.slice(2)
  if (cmd === 'pair') {
    if (arg === 'phone') { console.error('phones sign in now: `bun server.ts account add <name> --password` (or `account passwd <name>`)'); process.exit(1) }
    if (arg !== 'machine') { console.error('usage: pair machine [owner]'); process.exit(1) }
    console.log(pairCode(db, owner))
  } else if (cmd === 'tenant') {
    console.log(relayTenant(db))
  } else if (cmd === 'devices') {
    console.table(db.query('select id, kind, name, device_id, tenant_id, last_seen, version, protocol, revoked, pubkey is not null as encrypted from devices').all())
  } else if (cmd === 'account') {
    try {
      console.log(await accountCli(db, process.argv.slice(3)))
    } catch (e) {
      console.error((e as Error).message)
      process.exit(1)
    }
  } else if (cmd === 'invite') {
    try {
      console.log(inviteCli(db, process.argv.slice(3)))
    } catch (e) {
      console.error((e as Error).message)
      process.exit(1)
    }
  } else if (cmd === 'revoke') {
    console.log(db.run('update devices set revoked = 1 where id = ?', [Number(arg)]).changes ? 'revoked' : 'no such device')
  } else {
    const push = makePushSender(process.env)
    const auth = authConfig(process.env)
    if ((process.env.AUTH_EMAIL === '1' || process.env.AUTH_OAUTH?.trim()) && !auth.publicUrl.startsWith('https://'))
      console.warn('perch: email and OAuth sign-in need PERCH_PUBLIC_URL=https://…; they stay off')
    const server = Bun.serve({ port: Number(process.env.PORT ?? 8787), hostname: process.env.HOST ?? '127.0.0.1', ...app(db, push, auth) })
    const methods = [auth.password && 'password', auth.email && 'email', ...auth.oauth].filter(Boolean).join(', ') || 'code pairing only'
    console.log(`perch relay on ${server.url}, sign-in: ${methods}${push ? (process.env.PUSH_GATEWAY && process.env.PUSH_GATEWAY_KEY ? `, push via ${process.env.PUSH_GATEWAY}` : ', APNs enabled') : ''}`)
  }
}
