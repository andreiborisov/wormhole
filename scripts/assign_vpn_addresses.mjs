#!/usr/bin/env node
/**
 * Deterministic VPN subnet, client-IP, and FakeIP assignment.
 *
 *   node scripts/assign_vpn_addresses.mjs subnets < payload.json
 *   node scripts/assign_vpn_addresses.mjs client-ips [--state file] < payload.json
 *   node scripts/assign_vpn_addresses.mjs fakeip < payload.json
 *   node scripts/assign_vpn_addresses.mjs links < payload.json
 *   node scripts/assign_vpn_addresses.mjs --self-check
 *
 * Subnet seed: "{inventory}|{hostname}|{kind}"
 * Client IP seed: "{user}|{device}|{policy}": one IP per seed in each subnet
 * (auto/direct share a policy IP, strict/full share the other; extra paths
 * reuse the same IP). Seeds already in the saved state (--state, or `state`
 * in the payload) keep their IPs. New seeds, in sorted order per subnet,
 * start at their hash slot and probe forward to a free one. With `prune`,
 * saved seeds missing from the payload free their slots. With nothing saved
 * this is plain hash-and-probe, so a new inventory gets the same IPs as
 * before the state existed.
 * FakeIP: unique inventory `rules.profile` names, sorted, equal CIDR slices
 * of 198.18.0.0/15 and fc00::/18 (next power of two; leftover slices unused)
 * Node link seed: "{inventory}|{a}|{b}|link" with a < b. Each pair gets a /31
 * from 172.19.128.0/17, one UDP port both ends listen on, and an id used as
 * its fwmark, routing table and rule preference. All three are unique across
 * the inventory; collisions probe forward in sorted-pair order.
 */
import { createHash } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'

export const CLIENT_POLICIES = ['direct', 'full']
/** Format of the saved client IP state (ansible/local/<inventory>/client-ips.json). */
export const CLIENT_IP_STATE_VERSION = 1
export const DEFAULT_POOL = '10.0.0.0/8'
export const DEFAULT_PREFIX = 24
export const DEFAULT_KINDS = ['awg', 'wg']
export const FAKEIP_INET4_POOL = '198.18.0.0/15'
export const FAKEIP_INET6_POOL = 'fc00::/18'
// Inside INTERNAL_RESERVED 172.19.0.0/16, so client subnets never overlap it;
// the sing-box TUN /30 sits in 172.19.10.0/24, below this pool.
export const DEFAULT_LINK_POOL = '172.19.128.0/17'
export const DEFAULT_LINK_PORT_BASE = 51900
export const DEFAULT_LINK_PORT_COUNT = 100
export const DEFAULT_LINK_ID_BASE = 200
export const DEFAULT_LINK_ID_COUNT = 100

/** Always skipped, even if the inventory reserved list is empty. */
export const INTERNAL_RESERVED = [
  FAKEIP_INET4_POOL, // sing-box FakeIP
  '100.64.0.0/10', // Tailscale / CGNAT
  '172.19.0.0/16', // sing-box TUN
]

/** Host IDs never assigned to a client (.0 network, .1 server, .53 DNS, last broadcast). */
const RESERVED_HOST_IDS = new Set([0, 1, 53])

export function parseIpv4(ip) {
  const parts = String(ip)
    .split('.')
    .map((p) => Number(p))
  if (
    parts.length !== 4 ||
    parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)
  ) {
    throw new Error(`invalid IPv4 address: ${ip}`)
  }
  return (
    ((parts[0] << 24) >>> 0) +
    ((parts[1] << 16) >>> 0) +
    ((parts[2] << 8) >>> 0) +
    (parts[3] >>> 0)
  )
}

export function formatIpv4(n) {
  const x = n >>> 0
  return `${(x >>> 24) & 255}.${(x >>> 16) & 255}.${(x >>> 8) & 255}.${x & 255}`
}

export function parseCidr(cidr) {
  const text = String(cidr).trim()
  const slash = text.lastIndexOf('/')
  if (slash < 0) throw new Error(`invalid CIDR: ${cidr}`)
  const prefix = Number(text.slice(slash + 1))
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error(`invalid CIDR prefix: ${cidr}`)
  }
  const addr = parseIpv4(text.slice(0, slash))
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  const network = (addr & mask) >>> 0
  return {
    cidr: `${formatIpv4(network)}/${prefix}`,
    prefix,
    mask,
    network,
    size: 2 ** (32 - prefix),
  }
}

export function cidrsOverlap(a, b) {
  const mask = a.prefix < b.prefix ? a.mask : b.mask
  return (a.network & mask) >>> 0 === (b.network & mask) >>> 0
}

export function extraBitsForCount(count) {
  if (!Number.isInteger(count) || count < 1) {
    throw new Error(`profile count must be a positive integer, got ${count}`)
  }
  if (count === 1) return 0
  return Math.ceil(Math.log2(count))
}

export function parseIpv6(addr) {
  const text = String(addr).trim().toLowerCase()
  if (text.includes('.')) {
    throw new Error(`IPv4-mapped IPv6 is not supported: ${addr}`)
  }
  const halves = text.split('::')
  if (halves.length > 2) throw new Error(`invalid IPv6 address: ${addr}`)

  const parseGroups = (part) => {
    if (part === '') return []
    return part.split(':').map((group) => {
      if (!/^[0-9a-f]{1,4}$/.test(group)) {
        throw new Error(`invalid IPv6 address: ${addr}`)
      }
      return Number.parseInt(group, 16)
    })
  }

  const head = parseGroups(halves[0])
  const tail = halves.length === 2 ? parseGroups(halves[1]) : []
  const missing = 8 - head.length - tail.length
  if (missing < 0 || (halves.length === 1 && missing !== 0)) {
    throw new Error(`invalid IPv6 address: ${addr}`)
  }
  const groups =
    halves.length === 2 ? [...head, ...Array(missing).fill(0), ...tail] : head

  let n = 0n
  for (const group of groups) n = (n << 16n) + BigInt(group)
  return n
}

export function formatIpv6(n) {
  const groups = []
  let x = BigInt(n) & ((1n << 128n) - 1n)
  for (let i = 0; i < 8; i++) {
    groups.unshift((x & 0xffffn).toString(16))
    x >>= 16n
  }

  let bestStart = -1
  let bestLen = 0
  let i = 0
  while (i < 8) {
    if (groups[i] !== '0') {
      i += 1
      continue
    }
    let j = i
    while (j < 8 && groups[j] === '0') j += 1
    const len = j - i
    if (len > bestLen) {
      bestStart = i
      bestLen = len
    }
    i = j
  }

  if (bestLen < 2) return groups.join(':')
  const head = groups.slice(0, bestStart).join(':')
  const tail = groups.slice(bestStart + bestLen).join(':')
  return `${head}::${tail}`
}

export function parseIpv6Cidr(cidr) {
  const text = String(cidr).trim()
  const slash = text.lastIndexOf('/')
  if (slash < 0) throw new Error(`invalid CIDR: ${cidr}`)
  const prefix = Number(text.slice(slash + 1))
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
    throw new Error(`invalid CIDR prefix: ${cidr}`)
  }
  const addr = parseIpv6(text.slice(0, slash))
  const hostBits = 128n - BigInt(prefix)
  const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << hostBits
  const network = addr & mask
  return {
    cidr: `${formatIpv6(network)}/${prefix}`,
    prefix,
    mask,
    network,
  }
}

function sliceIpv4(pool, index, extraBits) {
  const newPrefix = pool.prefix + extraBits
  if (newPrefix > 32) {
    throw new Error(
      `cannot split ${pool.cidr} into ${2 ** extraBits} FakeIP slices`,
    )
  }
  const step = 2 ** (32 - newPrefix)
  const network = (pool.network + index * step) >>> 0
  return `${formatIpv4(network)}/${newPrefix}`
}

function sliceIpv6(pool, index, extraBits) {
  const newPrefix = pool.prefix + extraBits
  if (newPrefix > 128) {
    throw new Error(
      `cannot split ${pool.cidr} into ${2 ** extraBits} FakeIP slices`,
    )
  }
  const step = 1n << BigInt(128 - newPrefix)
  const network = pool.network + BigInt(index) * step
  return `${formatIpv6(network)}/${newPrefix}`
}

export function uniqueSortedProfiles(profiles) {
  if (!Array.isArray(profiles) || profiles.length === 0) {
    throw new Error('profiles is required')
  }
  const names = []
  const seen = new Set()
  profiles.forEach((profile, index) => {
    if (typeof profile !== 'string' || !profile.trim()) {
      throw new Error(`profile ${index} must be a non-empty string`)
    }
    const name = profile.trim()
    if (seen.has(name)) return
    seen.add(name)
    names.push(name)
  })
  names.sort()
  return names
}

export function assignFakeipRanges(input) {
  const names = uniqueSortedProfiles(input?.profiles)
  const extraBits = extraBitsForCount(names.length)
  const inet4Pool = parseCidr(input.inet4_pool || FAKEIP_INET4_POOL)
  const inet6Pool = parseIpv6Cidr(input.inet6_pool || FAKEIP_INET6_POOL)
  const result = {}
  names.forEach((name, index) => {
    result[name] = {
      inet4: sliceIpv4(inet4Pool, index, extraBits),
      inet6: sliceIpv6(inet6Pool, index, extraBits),
    }
  })
  return result
}

export function digest(seed) {
  return createHash('sha256')
    .update(String(seed), 'utf8')
    .digest()
    .readBigUInt64BE(0)
}

function usableHostIds(numAddresses) {
  const ids = []
  for (let i = 0; i < numAddresses; i++) {
    if (i === numAddresses - 1 || RESERVED_HOST_IDS.has(i)) continue
    ids.push(i)
  }
  if (ids.length === 0) {
    throw new Error(
      `no usable host addresses in a ${numAddresses}-address subnet`,
    )
  }
  return ids
}

export function pickSubnet(
  inventory,
  hostname,
  kind,
  pool,
  prefix,
  reservedNets,
) {
  const poolNet = typeof pool === 'string' ? parseCidr(pool) : pool
  if (poolNet.prefix > prefix) {
    throw new Error(
      `pool prefix ${poolNet.prefix} is longer than subnet prefix ${prefix}`,
    )
  }
  const count = 2 ** (prefix - poolNet.prefix)
  const step = 2 ** (32 - prefix)
  const seed = `${inventory}|${hostname}|${kind}`
  const start = Number(digest(seed) % BigInt(count))
  const subnetMask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0

  for (let i = 0; i < count; i++) {
    const idx = (start + i) % count
    const network = (poolNet.network + idx * step) >>> 0
    const candidate = {
      cidr: `${formatIpv4(network)}/${prefix}`,
      prefix,
      mask: subnetMask,
      network,
    }
    if (reservedNets.some((r) => cidrsOverlap(candidate, r))) continue
    return candidate.cidr
  }
  throw new Error(`no available /${prefix} in ${poolNet.cidr} for ${seed}`)
}

export function assignSubnets(input) {
  const inventory = input?.inventory
  if (!inventory) throw new Error('inventory is required')
  const pool = input.pool || DEFAULT_POOL
  const prefix = Number(input.prefix ?? DEFAULT_PREFIX)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error(`invalid prefix: ${input.prefix}`)
  }
  const reservedNets = [...INTERNAL_RESERVED, ...(input.reserved || [])].map(
    parseCidr,
  )
  const hosts = input.hosts
  if (!Array.isArray(hosts) || hosts.length === 0) {
    throw new Error('hosts is required')
  }
  const kinds = input.kinds?.length ? input.kinds : DEFAULT_KINDS
  const overrides = input.overrides || {}

  const result = {}
  const used = []

  function claim(cidr, label) {
    const net = parseCidr(cidr)
    for (const r of reservedNets) {
      if (cidrsOverlap(net, r)) {
        throw new Error(`${label} ${net.cidr} overlaps reserved ${r.cidr}`)
      }
    }
    for (const other of used) {
      if (cidrsOverlap(net, other.net)) {
        throw new Error(
          `${label} ${net.cidr} overlaps ${other.label} ${other.net.cidr}`,
        )
      }
    }
    used.push({ net, label })
    return net.cidr
  }

  for (const hostname of hosts) {
    if (!hostname) throw new Error('host name must be non-empty')
    result[hostname] = {}
    for (const kind of kinds) {
      const label = `${hostname}/${kind}`
      const override = overrides[hostname]?.[kind]
      if (override) {
        result[hostname][kind] = claim(override, label)
        continue
      }
      result[hostname][kind] = claim(
        pickSubnet(inventory, hostname, kind, pool, prefix, reservedNets),
        label,
      )
    }
  }
  return result
}

export function clientIpSeed(profile, index = 0) {
  if (!profile || typeof profile !== 'object') {
    throw new Error(`profile ${index} must be an object`)
  }
  const fields = ['user', 'device', 'policy']
  for (const field of fields) {
    const value = profile[field]
    if (typeof value !== 'string' || !value) {
      throw new Error(`profile ${index} missing ${field}`)
    }
    if (value.includes('|')) {
      throw new Error(`profile ${index} ${field} must not contain "|"`)
    }
  }
  if (!CLIENT_POLICIES.includes(profile.policy)) {
    throw new Error(
      `profile ${index} policy must be ${CLIENT_POLICIES.join(' or ')}`,
    )
  }
  return `${profile.user}|${profile.device}|${profile.policy}`
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function compareStrings(a, b) {
  if (a < b) return -1
  if (a > b) return 1
  return 0
}

function compareCidrs(a, b) {
  const x = parseCidr(a)
  const y = parseCidr(b)
  return x.network - y.network || x.prefix - y.prefix
}

/**
 * Validate a saved client IP state, {version, subnets: {cidr: {seed: ip}}},
 * and return it as Map<cidr, Map<seed, host id>>. No state is an empty map.
 * Anything malformed throws instead of being reassigned: a dropped entry
 * would silently move that client.
 */
export function parseClientIpState(state, label = 'client IP state') {
  const result = new Map()
  if (state === undefined || state === null) return result
  if (!isPlainObject(state)) throw new Error(`${label} must be an object`)
  if (state.version !== CLIENT_IP_STATE_VERSION) {
    throw new Error(
      `${label} version must be ${CLIENT_IP_STATE_VERSION}, got ${state.version}`,
    )
  }
  if (!isPlainObject(state.subnets)) {
    throw new Error(`${label} subnets must be an object`)
  }
  for (const [cidr, seeds] of Object.entries(state.subnets)) {
    const net = parseCidr(cidr)
    if (net.cidr !== cidr) {
      throw new Error(`${label} subnet ${cidr} must be written ${net.cidr}`)
    }
    if (!isPlainObject(seeds)) {
      throw new Error(`${label} subnet ${cidr} must map seeds to IPs`)
    }
    const usable = new Set(usableHostIds(net.size))
    const hostIds = new Map()
    const owners = new Map()
    for (const [seed, ip] of Object.entries(seeds)) {
      let addr
      try {
        addr = parseIpv4(ip)
      } catch {
        throw new Error(
          `${label} gives ${seed} ${JSON.stringify(ip)}, not an IPv4 address`,
        )
      }
      const hostId = addr - net.network
      if ((addr & net.mask) >>> 0 !== net.network || !usable.has(hostId)) {
        throw new Error(
          `${label} gives ${seed} ${ip}, not a client address in ${cidr}`,
        )
      }
      if (owners.has(hostId)) {
        throw new Error(
          `${label} gives ${ip} to both ${owners.get(hostId)} and ${seed}`,
        )
      }
      owners.set(hostId, seed)
      hostIds.set(seed, hostId)
    }
    result.set(cidr, hostIds)
  }
  return result
}

/** First host id from the seed's hash slot (wrapping) that is not taken. */
function probeClientHost(seed, usable, taken) {
  const start = Number(digest(seed) % BigInt(usable.length))
  for (let j = 0; j < usable.length; j++) {
    const candidate = usable[(start + j) % usable.length]
    if (!taken.has(candidate)) return candidate
  }
  return null
}

/**
 * {profiles, state?, prune?} -> {profiles (with ip), state, allocated,
 * released}. Only pass prune: true when profiles lists every client of the
 * inventory: a saved seed the payload does not list is then freed.
 */
export function assignClientIps(input) {
  const profiles = input?.profiles
  if (!Array.isArray(profiles)) throw new Error('profiles is required')
  const prune = input.prune ?? false
  if (typeof prune !== 'boolean') {
    throw new Error(`prune must be true or false, got ${prune}`)
  }
  const saved = parseClientIpState(input.state)
  if (prune && profiles.length === 0 && saved.size > 0) {
    throw new Error('refusing to free every saved client IP: no profiles')
  }

  const live = new Map()
  const keys = profiles.map((profile, index) => {
    const seed = clientIpSeed(profile, index)
    if (!profile.subnet) {
      throw new Error(`profile ${seed} missing subnet`)
    }
    const net = parseCidr(profile.subnet)
    if (!live.has(net.cidr)) live.set(net.cidr, new Set())
    live.get(net.cidr).add(seed)
    return { net, seed }
  })

  const subnets = new Map()
  const allocated = []
  const released = []
  const cidrs = [...new Set([...saved.keys(), ...live.keys()])]
  for (const cidr of cidrs.sort(compareCidrs)) {
    const net = parseCidr(cidr)
    const ipOf = (hostId) => formatIpv4(net.network + hostId)
    const seeds = live.get(cidr) ?? new Set()
    const hostIds = new Map()
    const previous = [...(saved.get(cidr) ?? [])]
    for (const [seed, hostId] of previous.sort(([a], [b]) =>
      compareStrings(a, b),
    )) {
      if (prune && !seeds.has(seed)) {
        released.push({ subnet: cidr, seed, ip: ipOf(hostId) })
      } else {
        hostIds.set(seed, hostId)
      }
    }

    const fresh = [...seeds].filter((seed) => !hostIds.has(seed))
    if (fresh.length > 0) {
      const usable = usableHostIds(net.size)
      const taken = new Set(hostIds.values())
      for (const seed of fresh.sort(compareStrings)) {
        const hostId = probeClientHost(seed, usable, taken)
        if (hostId === null) {
          throw new Error(`subnet ${cidr} exhausted while assigning ${seed}`)
        }
        taken.add(hostId)
        hostIds.set(seed, hostId)
        allocated.push({ subnet: cidr, seed, ip: ipOf(hostId) })
      }
    }
    if (hostIds.size > 0) subnets.set(cidr, { net, hostIds })
  }

  const state = { version: CLIENT_IP_STATE_VERSION, subnets: {} }
  for (const [cidr, { net, hostIds }] of subnets) {
    state.subnets[cidr] = Object.fromEntries(
      [...hostIds]
        .sort(([a], [b]) => compareStrings(a, b))
        .map(([seed, hostId]) => [seed, formatIpv4(net.network + hostId)]),
    )
  }

  return {
    profiles: profiles.map((profile, index) => {
      const { net, seed } = keys[index]
      const hostId = subnets.get(net.cidr).hostIds.get(seed)
      return { ...profile, ip: formatIpv4(net.network + hostId) }
    }),
    state,
    allocated,
    released,
  }
}

/**
 * client-ips with the state kept in a JSON file: a missing file means
 * nothing is saved yet. The file is rewritten (atomically) only when it
 * changes.
 */
export function assignClientIpsWithStateFile(input, path) {
  if (input?.state !== undefined) {
    throw new Error(
      'pass the client IP state in the payload or --state, not both',
    )
  }
  let before = null
  try {
    before = readFileSync(path, 'utf8')
  } catch (err) {
    if (err.code !== 'ENOENT') throw err
  }
  let state
  if (before !== null) {
    try {
      state = JSON.parse(before)
    } catch (err) {
      throw new Error(`${path}: ${err.message}`)
    }
    parseClientIpState(state, path)
  }

  const result = assignClientIps({ ...input, state })
  const text = `${JSON.stringify(result.state, null, 2)}\n`
  const changed = text !== before
  if (changed) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    const temp = `${path}.${process.pid}.tmp`
    writeFileSync(temp, text, { mode: 0o600 })
    renameSync(temp, path)
  }
  return {
    profiles: result.profiles,
    allocated: result.allocated,
    released: result.released,
    changed,
    created: before === null,
  }
}

function linkNodeName(name, label) {
  if (typeof name !== 'string' || !name.trim()) {
    throw new Error(`${label} must be a non-empty host name`)
  }
  if (name.includes('|')) throw new Error(`${label} must not contain "|"`)
  return name.trim()
}

/** Validate [a, b] pairs, order each pair, drop duplicates, sort the list. */
export function normalizeLinkPairs(pairs) {
  if (!Array.isArray(pairs)) throw new Error('pairs must be an array')
  const seen = new Map()
  pairs.forEach((pair, index) => {
    if (!Array.isArray(pair) || pair.length !== 2) {
      throw new Error(`pair ${index} must be [host, host]`)
    }
    const a = linkNodeName(pair[0], `pair ${index} first host`)
    const b = linkNodeName(pair[1], `pair ${index} second host`)
    if (a === b) throw new Error(`pair ${index} links ${a} to itself`)
    const ordered = a < b ? [a, b] : [b, a]
    seen.set(ordered.join('|'), ordered)
  })
  return [...seen.keys()].sort().map((key) => seen.get(key))
}

function positiveInteger(value, fallback, label) {
  const n = Number(value ?? fallback)
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`${label} must be a positive integer, got ${value}`)
  }
  return n
}

/** First index from start (wrapping) not in taken; marks it taken. */
function probeSlot(start, count, taken, label) {
  for (let i = 0; i < count; i++) {
    const slot = (start + i) % count
    if (!taken.has(slot)) {
      taken.add(slot)
      return slot
    }
  }
  throw new Error(`no free ${label} left`)
}

export function assignLinks(input) {
  const inventory = input?.inventory
  if (!inventory) throw new Error('inventory is required')
  const pool = parseCidr(input.pool || DEFAULT_LINK_POOL)
  if (pool.prefix > 31) throw new Error(`link pool ${pool.cidr} is too small`)
  const portBase = positiveInteger(
    input.port_base,
    DEFAULT_LINK_PORT_BASE,
    'port_base',
  )
  const portCount = positiveInteger(
    input.port_count,
    DEFAULT_LINK_PORT_COUNT,
    'port_count',
  )
  if (portBase + portCount - 1 > 65535) {
    throw new Error(`link ports ${portBase}+${portCount} exceed 65535`)
  }
  const idBase = positiveInteger(input.id_base, DEFAULT_LINK_ID_BASE, 'id_base')
  const idCount = positiveInteger(
    input.id_count,
    DEFAULT_LINK_ID_COUNT,
    'id_count',
  )
  // Ids double as rule preferences, which stop at 32765 (main is 32766).
  if (idBase + idCount - 1 > 32765) {
    throw new Error(`link ids ${idBase}+${idCount} exceed 32765`)
  }

  const pairs = normalizeLinkPairs(input.pairs || [])
  const slotCount = pool.size / 2
  const taken = { slot: new Set(), port: new Set(), id: new Set() }
  const links = pairs.map(([a, b]) => {
    const seed = `${inventory}|${a}|${b}|link`
    const slot = probeSlot(
      Number(digest(seed) % BigInt(slotCount)),
      slotCount,
      taken.slot,
      `/31 in ${pool.cidr}`,
    )
    const port =
      portBase +
      probeSlot(
        Number(digest(`${seed}|port`) % BigInt(portCount)),
        portCount,
        taken.port,
        'link port',
      )
    const id =
      idBase +
      probeSlot(
        Number(digest(`${seed}|id`) % BigInt(idCount)),
        idCount,
        taken.id,
        'link id',
      )
    const network = (pool.network + slot * 2) >>> 0
    return {
      a,
      b,
      cidr: `${formatIpv4(network)}/31`,
      a_ip: formatIpv4(network),
      b_ip: formatIpv4(network + 1),
      port,
      id,
    }
  })
  return { links }
}

function assert(condition, message) {
  if (!condition) throw new Error(`self-check failed: ${message}`)
}

function fails(fn) {
  try {
    fn()
  } catch {
    return true
  }
  return false
}

/** Saved client IPs: adding or removing a device never moves anyone else. */
function selfCheckSavedClientIps() {
  const subnet = '10.20.30.0/24'
  const device = (user, name, net = subnet) =>
    CLIENT_POLICIES.map((policy) => ({
      user,
      device: name,
      policy,
      subnet: net,
    }))
  const ipsOf = (result) =>
    Object.fromEntries(result.profiles.map((p) => [clientIpSeed(p), p.ip]))
  const seedsOf = (rows) =>
    rows
      .map((row) => row.seed)
      .sort()
      .join(' ')
  const unchanged = (ips, expected, what) => {
    for (const [seed, ip] of Object.entries(expected)) {
      assert(
        ips[seed] === ip,
        `${what} moved ${seed} from ${ip} to ${ips[seed]}`,
      )
    }
  }
  const family = [
    ...device('andrei', 'iphone'),
    ...device('andrei', 'macbook'),
    ...device('karina', 'iphone'),
    ...device('marina', 'ipad'),
  ]

  // Plain hash-and-probe, as before the state existed: an inventory with
  // nothing saved (new, or upgrading) must get exactly these.
  const pinned = {
    'andrei|iphone|direct': '10.20.30.204',
    'andrei|iphone|full': '10.20.30.80',
    'andrei|macbook|direct': '10.20.30.173',
    'andrei|macbook|full': '10.20.30.174',
    'karina|iphone|direct': '10.20.30.214',
    'karina|iphone|full': '10.20.30.81',
    'marina|ipad|direct': '10.20.30.123',
    'marina|ipad|full': '10.20.30.243',
  }
  const fresh = assignClientIps({ profiles: family })
  unchanged(ipsOf(fresh), pinned, 'a first run with nothing saved')
  assert(
    seedsOf(fresh.allocated) === Object.keys(pinned).sort().join(' '),
    'a first run allocates every seed',
  )
  const again = assignClientIps({
    profiles: [...family].reverse(),
    state: fresh.state,
    prune: true,
  })
  unchanged(ipsOf(again), pinned, 'a rerun')
  assert(
    again.allocated.length === 0 && again.released.length === 0,
    'a rerun allocates and frees nothing',
  )
  assert(
    JSON.stringify(again.state) === JSON.stringify(fresh.state),
    'a rerun leaves the state as it was',
  )

  // alice sorts before everyone, and alice|phone|direct starts on
  // andrei|iphone|direct's slot, so hash-and-probe alone would move andrei.
  const alice = device('alice', 'phone')
  const withAlice = [...family, ...alice]
  assert(
    alice.every((p) => Object.keys(pinned).every((s) => clientIpSeed(p) < s)),
    'alice must sort first',
  )
  const hashOnly = ipsOf(assignClientIps({ profiles: withAlice }))
  assert(
    hashOnly['alice|phone|direct'] === pinned['andrei|iphone|direct'],
    'alice|phone|direct must start on andrei|iphone|direct',
  )
  assert(
    hashOnly['andrei|iphone|direct'] !== pinned['andrei|iphone|direct'],
    'without a state, adding alice must move andrei|iphone|direct',
  )
  const added = assignClientIps({
    profiles: withAlice,
    state: fresh.state,
    prune: true,
  })
  unchanged(ipsOf(added), pinned, 'adding a device')
  assert(
    seedsOf(added.allocated) === 'alice|phone|direct alice|phone|full',
    'adding a device allocates only its seeds',
  )
  assert(added.released.length === 0, 'adding a device frees nothing')
  assert(
    new Set(Object.values(ipsOf(added))).size === 10,
    'the added device gets free IPs',
  )

  // Removing a device someone had probed past: an inventory that started
  // with alice, so andrei|iphone|direct sits one slot after its own.
  const hadAlice = assignClientIps({ profiles: withAlice })
  const hadAliceIps = ipsOf(hadAlice)
  assert(
    hadAliceIps['andrei|iphone|direct'] !== pinned['andrei|iphone|direct'],
    'andrei|iphone|direct must start displaced by alice',
  )
  const removed = assignClientIps({
    profiles: family,
    state: hadAlice.state,
    prune: true,
  })
  const others = Object.fromEntries(
    Object.keys(pinned).map((seed) => [seed, hadAliceIps[seed]]),
  )
  unchanged(ipsOf(removed), others, 'removing a device')
  assert(
    seedsOf(removed.released) === 'alice|phone|direct alice|phone|full',
    'removing a device frees its seeds',
  )
  assert(removed.allocated.length === 0, 'removing a device allocates nothing')
  assert(
    Object.keys(removed.state.subnets[subnet]).every(
      (seed) => !seed.startsWith('alice|'),
    ),
    'freed seeds leave the state',
  )
  const back = assignClientIps({
    profiles: withAlice,
    state: removed.state,
    prune: true,
  })
  unchanged(ipsOf(back), hadAliceIps, 're-adding the removed device')

  // Without prune (a partial run), unlisted seeds and subnets stay saved.
  const otherSubnet = '10.20.31.0/24'
  const both = assignClientIps({
    profiles: [...withAlice, ...device('karina', 'iphone', otherSubnet)],
  })
  const partial = assignClientIps({
    profiles: device('karina', 'iphone'),
    state: both.state,
  })
  assert(
    JSON.stringify(partial.state) === JSON.stringify(both.state),
    'a partial run keeps every saved seed',
  )
  assert(partial.released.length === 0, 'a partial run frees nothing')
  const pruned = assignClientIps({
    profiles: withAlice,
    state: both.state,
    prune: true,
  })
  assert(
    !(otherSubnet in pruned.state.subnets),
    'a full run drops a subnet nobody uses any more',
  )
  unchanged(ipsOf(pruned), hadAliceIps, 'dropping another subnet')

  // A broken state fails loudly instead of being reassigned.
  const saved = (seeds) => ({
    version: CLIENT_IP_STATE_VERSION,
    subnets: { [subnet]: seeds },
  })
  const broken = {
    'an IP outside its subnet': saved({
      'andrei|iphone|direct': '10.20.31.204',
    }),
    'the server address': saved({ 'andrei|iphone|direct': '10.20.30.1' }),
    'one IP for two seeds': saved({
      'andrei|iphone|direct': '10.20.30.9',
      'karina|iphone|direct': '10.20.30.9',
    }),
    'an unknown version': { version: 2, subnets: {} },
    'a subnet not written as its network': {
      version: CLIENT_IP_STATE_VERSION,
      subnets: { '10.20.30.7/24': {} },
    },
  }
  for (const [what, state] of Object.entries(broken)) {
    assert(
      fails(() => assignClientIps({ profiles: family, state })),
      `a state with ${what} must fail`,
    )
  }
  assert(
    fails(() =>
      assignClientIps({ profiles: [], state: fresh.state, prune: true }),
    ),
    'pruning everything because no profiles came must fail',
  )

  // The state file: created on the first run, rewritten only on change.
  const root = mkdtempSync(join(tmpdir(), 'wormhole-client-ips-'))
  try {
    const file = join(root, 'development', 'client-ips.json')
    const first = assignClientIpsWithStateFile({ profiles: family }, file)
    assert(
      first.changed && first.created,
      'the first run creates the state file',
    )
    unchanged(ipsOf(first), pinned, 'the first file run')
    assert(
      readFileSync(file, 'utf8') ===
        `${JSON.stringify(fresh.state, null, 2)}\n`,
      'the state file holds the saved IPs',
    )
    const second = assignClientIpsWithStateFile(
      { profiles: family, prune: true },
      file,
    )
    assert(
      !second.changed && !second.created,
      'an unchanged state is not rewritten',
    )
    const third = assignClientIpsWithStateFile(
      { profiles: withAlice, prune: true },
      file,
    )
    assert(third.changed, 'a new device updates the state file')
    unchanged(ipsOf(third), pinned, 'adding a device through the file')
    writeFileSync(file, '{')
    assert(
      fails(() => assignClientIpsWithStateFile({ profiles: family }, file)),
      'a corrupt state file must fail',
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

export function selfCheck() {
  const reserved = ['10.0.0.0/16']
  const base = {
    pool: DEFAULT_POOL,
    prefix: DEFAULT_PREFIX,
    reserved,
    hosts: ['ru-1', 'sw-1'],
    kinds: DEFAULT_KINDS,
    overrides: {},
  }

  const first = assignSubnets({ ...base, inventory: 'development' })
  const second = assignSubnets({ ...base, inventory: 'development' })
  assert(
    JSON.stringify(first) === JSON.stringify(second),
    'subnets are deterministic',
  )

  for (const host of base.hosts) {
    for (const kind of DEFAULT_KINDS) {
      assert(
        !first[host][kind].startsWith('10.0.'),
        `${host}/${kind} landed in reserved 10.0.0.0/16`,
      )
    }
  }

  const production = assignSubnets({ ...base, inventory: 'production' })
  assert(
    first['ru-1'].awg !== production['ru-1'].awg,
    'inventory name must change the subnet',
  )
  assert(
    first['ru-1'].awg !== first['sw-1'].awg,
    'hostname must change the subnet',
  )
  assert(first['ru-1'].awg !== first['ru-1'].wg, 'kind must change the subnet')

  const overridden = assignSubnets({
    ...base,
    inventory: 'development',
    hosts: ['ru-1'],
    overrides: { 'ru-1': { awg: '10.47.25.0/24' } },
  })
  assert(
    overridden['ru-1'].awg === '10.47.25.0/24',
    'inventory subnet override',
  )

  let reservedOverrideFailed = false
  try {
    assignSubnets({
      ...base,
      inventory: 'development',
      hosts: ['ru-1'],
      kinds: ['awg'],
      overrides: { 'ru-1': { awg: '10.0.1.0/24' } },
    })
  } catch {
    reservedOverrideFailed = true
  }
  assert(reservedOverrideFailed, 'override inside reserved range must fail')

  const subnet = first['ru-1'].awg
  const clientProfile = (overrides) => ({
    user: 'andrei',
    device: 'iphone',
    entry: 'ru-1',
    exit: 'sw-1',
    mode: 'auto',
    policy: 'direct',
    subnet,
    ...overrides,
  })
  const profiles = [
    clientProfile({ device: 'macbook', mode: 'full', policy: 'full' }),
    clientProfile({ device: 'iphone', mode: 'auto', policy: 'direct' }),
    clientProfile({ device: 'iphone', mode: 'direct', policy: 'direct' }),
    clientProfile({ device: 'iphone', mode: 'strict', policy: 'full' }),
    clientProfile({ device: 'iphone', mode: 'full', policy: 'full' }),
  ]
  const assigned = assignClientIps({ profiles })
  const reordered = assignClientIps({ profiles: [...profiles].reverse() })
  const bySeed = (rows) =>
    Object.fromEntries(
      [...rows.profiles]
        .sort((a, b) => clientIpSeed(a).localeCompare(clientIpSeed(b)))
        .map((p) => [clientIpSeed(p), p.ip]),
    )
  assert(
    JSON.stringify(bySeed(assigned)) === JSON.stringify(bySeed(reordered)),
    'client IPs must not depend on input order',
  )

  const iphone = assigned.profiles.filter((p) => p.device === 'iphone')
  const macbook = assigned.profiles.filter((p) => p.device === 'macbook')
  const iphoneDirect = iphone.filter((p) => p.policy === 'direct')
  const iphoneFull = iphone.filter((p) => p.policy === 'full')
  assert(iphone.length === 4, 'expected four iphone mode profiles')
  assert(iphoneDirect.length === 2, 'expected auto and direct iphone profiles')
  assert(iphoneFull.length === 2, 'expected strict and full iphone profiles')
  assert(
    iphoneDirect[0].ip === iphoneDirect[1].ip,
    'auto and direct must share one IP per device',
  )
  assert(
    iphoneFull[0].ip === iphoneFull[1].ip,
    'strict and full must share one IP per device',
  )
  assert(
    iphoneDirect[0].ip !== iphoneFull[0].ip,
    'direct and full policies must use different IPs',
  )
  assert(macbook.length === 1, 'expected one macbook profile')
  assert(
    macbook[0].ip !== iphoneDirect[0].ip,
    'different devices must get different IPs',
  )

  const uniqueIps = new Set(assigned.profiles.map((p) => p.ip))
  assert(uniqueIps.size === 3, 'two devices and two policies use three IPs')
  for (const ip of uniqueIps) {
    const last = Number(ip.split('.')[3])
    assert(
      last !== 0 && last !== 1 && last !== 53 && last !== 255,
      `reserved host id assigned to ${ip}`,
    )
  }

  const sameDeviceAcrossPaths = assignClientIps({
    profiles: [
      clientProfile({
        entry: 'ru-1',
        exit: 'sw-1',
        mode: 'auto',
        policy: 'direct',
      }),
      clientProfile({
        entry: 'de-1',
        exit: 'sw-1',
        mode: 'direct',
        policy: 'direct',
      }),
    ],
  })
  assert(
    sameDeviceAcrossPaths.profiles[0].ip ===
      sameDeviceAcrossPaths.profiles[1].ip,
    'a device keeps one IP in a subnet across entry/exit for a policy',
  )

  selfCheckSavedClientIps()

  const two = assignFakeipRanges({ profiles: ['ru', 'non-ru'] })
  const twoAgain = assignFakeipRanges({ profiles: ['non-ru', 'ru', 'ru'] })
  assert(
    JSON.stringify(two) === JSON.stringify(twoAgain),
    'FakeIP slices ignore host order and duplicate profiles',
  )
  assert(
    two['non-ru'].inet4 === '198.18.0.0/16',
    'non-ru gets the first IPv4 half',
  )
  assert(two.ru.inet4 === '198.19.0.0/16', 'ru gets the second IPv4 half')
  assert(two['non-ru'].inet6 === 'fc00::/19', 'non-ru gets the first IPv6 half')
  assert(two.ru.inet6 === 'fc00:2000::/19', 'ru gets the second IPv6 half')

  const one = assignFakeipRanges({ profiles: ['ru'] })
  assert(one.ru.inet4 === FAKEIP_INET4_POOL, 'one profile keeps the IPv4 pool')
  assert(one.ru.inet6 === FAKEIP_INET6_POOL, 'one profile keeps the IPv6 pool')

  const three = assignFakeipRanges({ profiles: ['c', 'a', 'b'] })
  assert(three.a.inet4 === '198.18.0.0/17', 'three profiles start at /17')
  assert(three.b.inet4 === '198.18.128.0/17', 'second of three is the next /17')
  assert(
    three.c.inet4 === '198.19.0.0/17',
    'third of three leaves one /17 unused',
  )
  assert(three.a.inet6 === 'fc00::/20', 'three profiles split IPv6 at /20')
  assert(
    three.b.inet6 === 'fc00:1000::/20',
    'second IPv6 slice is fc00:1000::/20',
  )
  assert(
    three.c.inet6 === 'fc00:2000::/20',
    'third IPv6 slice is fc00:2000::/20',
  )

  let fakeipOverflowFailed = false
  try {
    assignFakeipRanges({
      profiles: ['a', 'b', 'c', 'd', 'e'],
      inet4_pool: '198.18.0.0/30',
    })
  } catch {
    fakeipOverflowFailed = true
  }
  assert(
    fakeipOverflowFailed,
    'too many FakeIP slices for a tiny pool must fail',
  )

  const linked = assignLinks({
    inventory: 'development',
    pairs: [
      ['ru', 'fr'],
      ['nl', 'ru'],
    ],
  })
  const linkedAgain = assignLinks({
    inventory: 'development',
    pairs: [
      ['ru', 'nl'],
      ['fr', 'ru'],
      ['ru', 'fr'],
    ],
  })
  assert(
    JSON.stringify(linked) === JSON.stringify(linkedAgain),
    'links ignore pair order, orientation and duplicates',
  )
  assert(linked.links.length === 2, 'two distinct pairs make two links')
  assert(
    linked.links[0].a === 'fr' && linked.links[0].b === 'ru',
    'link ends are sorted and links are listed in pair order',
  )
  const linkPool = parseCidr(DEFAULT_LINK_POOL)
  for (const link of linked.links) {
    const net = parseCidr(link.cidr)
    assert(net.prefix === 31, `${link.cidr} must be a /31`)
    assert(cidrsOverlap(net, linkPool), `${link.cidr} must be in the pool`)
    assert(
      parseIpv4(link.b_ip) === parseIpv4(link.a_ip) + 1 &&
        parseIpv4(link.a_ip) === net.network,
      `${link.cidr} ends are its two addresses`,
    )
    assert(
      link.port >= DEFAULT_LINK_PORT_BASE &&
        link.port < DEFAULT_LINK_PORT_BASE + DEFAULT_LINK_PORT_COUNT,
      `link port ${link.port} out of range`,
    )
    assert(
      link.id >= DEFAULT_LINK_ID_BASE &&
        link.id < DEFAULT_LINK_ID_BASE + DEFAULT_LINK_ID_COUNT,
      `link id ${link.id} out of range`,
    )
  }
  for (const field of ['cidr', 'port', 'id']) {
    const values = new Set(linked.links.map((l) => l[field]))
    assert(values.size === linked.links.length, `link ${field}s must differ`)
  }
  assert(
    !cidrsOverlap(parseCidr('172.19.10.0/30'), linkPool),
    'link pool must not overlap the sing-box TUN',
  )

  const crowded = assignLinks({
    inventory: 'development',
    pairs: [
      ['a', 'b'],
      ['a', 'c'],
      ['b', 'c'],
    ],
    pool: '172.19.128.0/29',
    port_count: 3,
    id_count: 3,
  })
  for (const field of ['cidr', 'port', 'id']) {
    const values = new Set(crowded.links.map((l) => l[field]))
    assert(values.size === 3, `probing must keep link ${field}s unique`)
  }
  let crowdedFailed = false
  try {
    assignLinks({
      inventory: 'development',
      pairs: [
        ['a', 'b'],
        ['a', 'c'],
      ],
      pool: '172.19.128.0/31',
    })
  } catch {
    crowdedFailed = true
  }
  assert(crowdedFailed, 'more links than /31s in the pool must fail')

  let selfLinkFailed = false
  try {
    assignLinks({ inventory: 'development', pairs: [['ru', 'ru']] })
  } catch {
    selfLinkFailed = true
  }
  assert(selfLinkFailed, 'a node cannot link to itself')
  assert(
    assignLinks({ inventory: 'development', pairs: [] }).links.length === 0,
    'no pairs means no links',
  )
}

async function readStdin() {
  const chunks = []
  for await (const chunk of process.stdin) chunks.push(chunk)
  return Buffer.concat(chunks).toString('utf8')
}

function isCli() {
  const entry = process.argv[1]
  if (!entry) return false
  return import.meta.url === pathToFileURL(entry).href
}

const USAGE =
  'Usage: node scripts/assign_vpn_addresses.mjs <subnets|client-ips|fakeip|links> < payload.json\n' +
  '       node scripts/assign_vpn_addresses.mjs client-ips --state <file> < payload.json\n' +
  '       node scripts/assign_vpn_addresses.mjs --self-check\n'

const OPERATIONS = {
  subnets: assignSubnets,
  'client-ips': assignClientIps,
  fakeip: assignFakeipRanges,
  links: assignLinks,
}

/** client-ips [--state file | --state=file] -> the state file path or null. */
function stateFileArg(args) {
  let path = null
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--state') {
      path = args[++i] ?? ''
    } else if (args[i].startsWith('--state=')) {
      path = args[i].slice('--state='.length)
    } else {
      throw new Error(`unknown client-ips argument: ${args[i]}`)
    }
  }
  if (path === '') throw new Error('--state needs a file path')
  return path
}

if (isCli()) {
  try {
    const args = process.argv.slice(2)
    if (args.includes('-h') || args.includes('--help')) {
      process.stdout.write(USAGE)
      process.exit(0)
    }
    if (args[0] === '--self-check') {
      selfCheck()
      process.stdout.write('ok\n')
      process.exit(0)
    }
    const operation = OPERATIONS[args[0]]
    if (!operation) {
      process.stderr.write(USAGE)
      process.exit(1)
    }
    const statePath =
      args[0] === 'client-ips' ? stateFileArg(args.slice(1)) : null
    const raw = (await readStdin()).trim()
    if (!raw) throw new Error('stdin JSON payload is required')
    const payload = JSON.parse(raw)
    const result = statePath
      ? assignClientIpsWithStateFile(payload, statePath)
      : operation(payload)
    process.stdout.write(`${JSON.stringify(result)}\n`)
  } catch (err) {
    console.error(`error: ${err.message}`)
    process.exit(1)
  }
}
