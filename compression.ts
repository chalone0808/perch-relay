// HTTP compression for the sync endpoint: RFC 9110 Accept-Encoding negotiation, gzip framing and
// bounded single-member decoding. The laptop keeps an equivalent copy in src/compression.ts; the
// two deployments are independent checkouts and must not import each other.
import { gzip as zlibGzip, inflateRawSync } from 'node:zlib'

/** Start compressing serialized sync bodies at 1 KiB. */
export const GZIP_THRESHOLD = 1024
/** When identity is acceptable, a gzip body must save both 128 bytes and 10%. */
export const GZIP_MIN_SAVING = 128
export const GZIP_MIN_RATIO = 0.10
/** Gzip member overhead (10-byte header + 8-byte trailer) plus `content-encoding: gzip\r\n`. */
export const GZIP_ENCODING_OVERHEAD = 42
/** Never run more than this many gzip jobs at once; fall back to identity when allowed. */
export const MAX_CONCURRENT_GZIP = 2

export type AcceptEncoding = { gzip: boolean; identity: boolean }
export type ContentEncoding = 'identity' | 'gzip' | 'unsupported'

const IDENTITY_ONLY: AcceptEncoding = Object.freeze({ gzip: false, identity: true })
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
const QVALUE = /^(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/

/// Parse an Accept-Encoding value. Missing, empty or malformed headers mean identity, so a
/// hand-written or truncated header can never force an encoding the client did not ask for.
export function parseAcceptEncoding(header: string | null | undefined): AcceptEncoding {
  if (header == null) return IDENTITY_ONLY
  const value = header.trim()
  if (!value) return IDENTITY_ONLY

  const qualities = new Map<string, number>()
  for (const raw of value.split(',')) {
    const part = raw.trim()
    if (!part) return IDENTITY_ONLY
    const pieces = part.split(';')
    const token = pieces.shift()!.trim()
    if (!TOKEN.test(token)) return IDENTITY_ONLY
    let q = 1
    for (const rawParam of pieces) {
      const param = rawParam.trim()
      const eq = param.indexOf('=')
      if (eq < 0) return IDENTITY_ONLY
      const name = param.slice(0, eq).trim().toLowerCase()
      const val = param.slice(eq + 1).trim()
      if (name !== 'q' || !QVALUE.test(val)) return IDENTITY_ONLY
      q = Number(val)
    }
    qualities.set(token.toLowerCase(), q)
  }
  if (!qualities.size) return IDENTITY_ONLY

  const wildcard = qualities.get('*')
  // An explicit token always wins over `*`. A missing identity entry is acceptable unless the
  // wildcard explicitly excludes it.
  const gzip = qualities.get('gzip') ?? wildcard ?? 0
  const identity = qualities.get('identity') ?? (wildcard === 0 ? 0 : 1)
  return { gzip: gzip > 0, identity: identity > 0 }
}

export const acceptable = (encoding: AcceptEncoding) => encoding.gzip || encoding.identity

/// A Content-Encoding value we can decode on the sync endpoint. Stacked or parameterised values
/// are unsupported, not silently treated as gzip.
export function parseContentEncoding(header: string | null | undefined): ContentEncoding {
  if (header == null) return 'identity'
  const value = header.trim().toLowerCase()
  if (!value || value === 'identity') return 'identity'
  if (value === 'gzip') return 'gzip'
  return 'unsupported'
}

/// Whether a gzip candidate beats identity after its added header/member cost.
export function gzipSavesEnough(identityBytes: number, gzipBytes: number): boolean {
  if (identityBytes < GZIP_THRESHOLD) return false
  const saved = identityBytes - (gzipBytes + GZIP_ENCODING_OVERHEAD)
  return saved >= GZIP_MIN_SAVING && saved >= identityBytes * GZIP_MIN_RATIO
}

/// Merge `Accept-Encoding` into an existing Vary value without duplicating it.
export function mergeVary(existing: string | null | undefined): string {
  const parts = (existing ?? '').split(',').map((p) => p.trim()).filter(Boolean)
  if (!parts.some((p) => p.toLowerCase() === 'accept-encoding')) parts.push('Accept-Encoding')
  return parts.join(', ')
}

let activeGzip = 0
const gzipWaiters: (() => void)[] = []

export const compressionBusy = () => activeGzip >= MAX_CONCURRENT_GZIP

/// Wait for a slot. A releaser hands its slot directly to the next waiter, so the count never
/// dips and a fresh caller cannot steal the slot from an already-woken waiter.
function acquireGzipSlot(): Promise<void> | void {
  if (activeGzip < MAX_CONCURRENT_GZIP) {
    activeGzip++
    return
  }
  return new Promise<void>((resolve) => gzipWaiters.push(resolve))
}

function releaseGzipSlot() {
  const next = gzipWaiters.shift()
  if (next) next()
  else activeGzip = Math.max(0, activeGzip - 1)
}

/// Compress with a small concurrency cap. zlib's asynchronous entry point runs on the worker
/// pool, so a large batch does not block Bun's event loop.
export async function gzipBytes(data: Uint8Array): Promise<Uint8Array> {
  await acquireGzipSlot()
  try {
    return await new Promise<Uint8Array>((resolve, reject) => {
      zlibGzip(data, (err, out) => (err ? reject(err) : resolve(new Uint8Array(out))))
    })
  } finally {
    releaseGzipSlot()
  }
}

export class GzipDecodeError extends Error {
  constructor(readonly status: 400 | 413, message: string) {
    super(message)
    this.name = 'GzipDecodeError'
  }
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    table[n] = c >>> 0
  }
  return table
})()

export function crc32(data: Uint8Array): number {
  let c = 0xffffffff
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]!) & 0xff]! ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

const malformed = (why: string) => new GzipDecodeError(400, why)

/// Decode exactly one gzip member and reject trailing bytes, stacked members, bad checksums and
/// any output beyond `limit`. Bun's gunzip accepts concatenated members, so this parses the
/// member framing itself and asks zlib how much of the input the first DEFLATE stream consumed.
export function ungzipSingleMember(data: Uint8Array, limit: number): Uint8Array {
  if (data.length < 18) throw malformed('truncated gzip')
  if (data[0] !== 0x1f || data[1] !== 0x8b) throw malformed('bad gzip magic')
  if (data[2] !== 8) throw malformed('unsupported gzip method')
  const flags = data[3]!
  if (flags & 0xe0) throw malformed('reserved gzip flags')

  let p = 10
  if (flags & 0x04) {
    if (p + 2 > data.length) throw malformed('truncated gzip extra')
    const xlen = data[p]! | (data[p + 1]! << 8)
    p += 2 + xlen
    if (p > data.length) throw malformed('truncated gzip extra')
  }
  for (const bit of [0x08, 0x10]) {
    if (!(flags & bit)) continue
    while (p < data.length && data[p] !== 0) p++
    if (p >= data.length) throw malformed('truncated gzip name')
    p++
  }
  if (flags & 0x02) {
    p += 2
    if (p > data.length) throw malformed('truncated gzip header crc')
  }
  if (data.length - p < 8) throw malformed('truncated gzip')

  let output: Uint8Array
  let consumed: number
  try {
    const info = inflateRawSync(data.subarray(p), { info: true, maxOutputLength: limit }) as any
    output = new Uint8Array(info.buffer)
    consumed = Number(info.engine?.bytesWritten)
  } catch (e) {
    if ((e as { code?: string }).code === 'ERR_BUFFER_TOO_LARGE') throw new GzipDecodeError(413, 'gzip output too large')
    throw malformed('bad deflate stream')
  }
  if (!Number.isInteger(consumed) || consumed < 0) throw malformed('bad deflate stream')

  const trailer = p + consumed
  if (data.length - trailer !== 8) throw malformed('trailing gzip data')
  const expectedCrc = (data[trailer]! | (data[trailer + 1]! << 8) | (data[trailer + 2]! << 16) | (data[trailer + 3]! << 24)) >>> 0
  const expectedSize = (data[trailer + 4]! | (data[trailer + 5]! << 8) | (data[trailer + 6]! << 16) | (data[trailer + 7]! << 24)) >>> 0
  if (crc32(output) !== expectedCrc) throw malformed('gzip crc mismatch')
  if ((output.length >>> 0) !== expectedSize) throw malformed('gzip size mismatch')
  return output
}

export type BoundedBody =
  | { ok: true; bytes: Uint8Array }
  | { ok: false; status: 400 | 413 }

/// Read a request body without trusting Content-Length. Chunked bodies are bounded as they stream.
export async function readBoundedBody(req: Request, limit: number): Promise<BoundedBody> {
  const declared = req.headers.get('content-length')
  if (declared != null) {
    if (!/^\d+$/.test(declared)) return { ok: false, status: 400 }
    if (Number(declared) > limit) return { ok: false, status: 413 }
  }
  if (!req.body) return { ok: true, bytes: new Uint8Array(0) }
  const reader = req.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    if (!value) continue
    total += value.byteLength
    if (total > limit) {
      try { await reader.cancel() } catch {}
      return { ok: false, status: 413 }
    }
    chunks.push(value)
  }
  if (chunks.length === 1) return { ok: true, bytes: chunks[0]! }
  const bytes = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  return { ok: true, bytes }
}

const utf8 = new TextDecoder('utf-8', { fatal: true })

/// Strict UTF-8, returning null instead of replacement characters.
export function decodeUtf8(bytes: Uint8Array): string | null {
  try { return utf8.decode(bytes) } catch { return null }
}

/// Build a successful sync response. Serialize once, negotiate once, and never encode twice.
/// Error bodies do not go through here and stay identity.
export async function syncJsonResponse(
  body: string,
  accept: AcceptEncoding,
  headers: Record<string, string> = {},
): Promise<Response> {
  const identity = new TextEncoder().encode(body)
  let gzipped: Uint8Array | null = null
  const worthTrying = accept.gzip && (identity.length >= GZIP_THRESHOLD || !accept.identity)
  if (worthTrying && !(compressionBusy() && accept.identity)) {
    try { gzipped = await gzipBytes(identity) } catch { gzipped = null }
  }
  const useGzip = gzipped != null && (accept.identity ? gzipSavesEnough(identity.length, gzipped.length) : true)
  // A client that forbids identity must not receive it; a failed encoder is a server error.
  if (!useGzip && !accept.identity && worthTrying) return identityJson({ error: 'compression failed' }, 500)
  const h = new Headers(headers)
  h.set('content-type', 'application/json; charset=utf-8')
  h.set('cache-control', 'no-store')
  h.set('vary', mergeVary(h.get('vary')))
  if (useGzip) h.set('content-encoding', 'gzip')
  return new Response(useGzip ? gzipped! : identity, { status: 200, headers: h })
}

/// Identity JSON for 406 and other error responses; they are never compressed.
export function identityJson(body: unknown, status: number): Response {
  return Response.json(body, {
    status,
    headers: { 'cache-control': 'no-store', vary: 'Accept-Encoding' },
  })
}
