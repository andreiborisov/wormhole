/**
 * CIDR math shared by the rule scripts: parsing, lossless merging, and lossy
 * compression of route lists.
 */
import { isIP } from 'node:net'

export function parseCidr(text) {
  const raw = String(text || '').trim()
  if (!raw || raw.startsWith('#') || raw.startsWith(';')) return null
  const slash = raw.lastIndexOf('/')
  const address = slash === -1 ? raw : raw.slice(0, slash)
  const version = isIP(address)
  if (!version) return null
  const bits = version === 6 ? 128 : 32
  const prefix = slash === -1 ? bits : Number.parseInt(raw.slice(slash + 1), 10)
  if (Number.isNaN(prefix) || prefix < 0 || prefix > bits) return null
  return { address, prefix, version, bits }
}

function ipv4ToBigInt(address) {
  const parts = address.split('.').map((part) => Number(part))
  if (
    parts.length !== 4 ||
    parts.some((part) => Number.isNaN(part) || part < 0 || part > 255)
  ) {
    throw new Error(`invalid ipv4: ${address}`)
  }
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  )
}

function expandIpv6Groups(address) {
  let head = address
  let tail = ''
  if (address.includes('.')) {
    const lastColon = address.lastIndexOf(':')
    const v4 = address.slice(lastColon + 1)
    const v4int = ipv4ToBigInt(v4)
    const hi = Number((v4int >> 16n) & 0xffffn).toString(16)
    const lo = Number(v4int & 0xffffn).toString(16)
    head = `${address.slice(0, lastColon)}:${hi}:${lo}`
  }
  if (head.includes('::')) {
    const parts = head.split('::')
    if (parts.length !== 2) throw new Error(`invalid ipv6: ${address}`)
    ;[head, tail] = parts
  }
  const headGroups = head ? head.split(':') : []
  const tailGroups = tail ? tail.split(':') : []
  const missing = 8 - headGroups.length - tailGroups.length
  if (missing < 0) throw new Error(`invalid ipv6: ${address}`)
  return [...headGroups, ...Array(missing).fill('0'), ...tailGroups].map(
    (group) => {
      const value = Number.parseInt(group || '0', 16)
      if (Number.isNaN(value) || value < 0 || value > 0xffff) {
        throw new Error(`invalid ipv6: ${address}`)
      }
      return value
    },
  )
}

function ipv6ToBigInt(address) {
  return expandIpv6Groups(address).reduce(
    (acc, group) => (acc << 16n) | BigInt(group),
    0n,
  )
}

export function ipToBigInt(address, version) {
  return version === 6 ? ipv6ToBigInt(address) : ipv4ToBigInt(address)
}

function bigIntToIpv4(value) {
  return [
    Number((value >> 24n) & 255n),
    Number((value >> 16n) & 255n),
    Number((value >> 8n) & 255n),
    Number(value & 255n),
  ].join('.')
}

function bigIntToIpv6(value) {
  const groups = []
  let rest = value
  for (let i = 0; i < 8; i++) {
    groups.unshift(Number(rest & 0xffffn).toString(16))
    rest >>= 16n
  }
  let bestStart = -1
  let bestLen = 0
  let i = 0
  while (i < 8) {
    if (groups[i] !== '0') {
      i++
      continue
    }
    let j = i
    while (j < 8 && groups[j] === '0') j++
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

export function cidrToRange(cidr) {
  const parsed = typeof cidr === 'string' ? parseCidr(cidr) : cidr
  if (!parsed) return null
  const { address, prefix, version, bits } = parsed
  const ip = ipToBigInt(address, version)
  const hostBits = BigInt(bits - prefix)
  const size = 1n << hostBits
  const mask = size - 1n
  const start = ip & ~mask
  return { version, bits, start, end: start + size - 1n }
}

export function rangeToCidrs(start, end, bits) {
  const cidrs = []
  let cursor = start
  while (cursor <= end) {
    let hostBits = 0
    while (hostBits < bits) {
      const size = 1n << BigInt(hostBits + 1)
      if ((cursor & (size - 1n)) !== 0n) break
      if (cursor + size - 1n > end) break
      hostBits++
    }
    const prefix = bits - hostBits
    const address = bits === 32 ? bigIntToIpv4(cursor) : bigIntToIpv6(cursor)
    cidrs.push(`${address}/${prefix}`)
    cursor += 1n << BigInt(hostBits)
  }
  return cidrs
}

export function mergeCidrs(values) {
  const groups = { 4: [], 6: [] }
  for (const value of values) {
    const range = cidrToRange(value)
    if (!range) continue
    groups[range.version].push(range)
  }

  const merged = []
  for (const version of [4, 6]) {
    const ranges = groups[version].sort((a, b) => {
      if (a.start === b.start) return a.end < b.end ? -1 : a.end > b.end ? 1 : 0
      return a.start < b.start ? -1 : 1
    })
    const collapsed = []
    for (const range of ranges) {
      const last = collapsed[collapsed.length - 1]
      if (last && range.start <= last.end + 1n) {
        if (range.end > last.end) last.end = range.end
        continue
      }
      collapsed.push({ ...range })
    }
    for (const range of collapsed) {
      merged.push(...rangeToCidrs(range.start, range.end, range.bits))
    }
  }
  return merged
}

/**
 * Space a widened route must never take in: LANs, CGNAT (Tailscale), FakeIP,
 * loopback, link-local, multicast, documentation and the IPv6 ULA range.
 */
const reservedCidrs = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/3',
  '::/8',
  '64:ff9b::/96',
  '2001:db8::/32',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
]

// A route cost counts single IPv4 addresses, but /48 networks (one site) for
// IPv6.
const routeCostUnit = { 4: 1n, 6: 1n << 80n }

/**
 * Merge CIDRs and join neighbours into larger blocks even when that takes in
 * addresses nobody asked for. `routeCost` is the price of one route: routes
 * are joined when that adds at most this much space per route saved, in
 * addresses (`ipv4`) and /48s (`ipv6`). The result has the lowest possible
 * total of added space + routeCost x routes, so no other list of the same
 * length adds less. 0 merges losslessly.
 *
 * Never adds reserved space or anything in `avoid`.
 */
export function compressCidrs(values, { routeCost = {}, avoid = [] } = {}) {
  const blocks = mergeCidrs(values).map(cidrToRange)
  const barred = [...reservedCidrs, ...avoid].map(cidrToRange).filter(Boolean)
  return [4, 6].flatMap((version) => {
    const own = blocks.filter((block) => block.version === version)
    const cover = joinBlocks(own, 0n, version === 6 ? 128 : 32, {
      cost: BigInt(routeCost[`ipv${version}`] ?? 0) * routeCostUnit[version],
      barred: barred.filter((range) => range.version === version),
    })
    return cover.blocks.flatMap(({ start, end, bits }) =>
      rangeToCidrs(start, end, bits),
    )
  })
}

/**
 * Best cover for the sorted blocks inside the network of `hostBits` host bits
 * at `start`: the best covers of its halves, or the whole network if cheaper.
 * `used` is the space the blocks held originally, `added` what the cover adds.
 */
function joinBlocks(blocks, start, hostBits, { cost, barred }) {
  if (blocks.length < 2) {
    return { blocks, used: countBlocks(blocks), added: 0n }
  }
  const size = 1n << BigInt(hostBits)
  const middle = start + size / 2n
  const half = (part, at) =>
    joinBlocks(part, at, hostBits - 1, { cost, barred })
  const low = half(
    blocks.filter((block) => block.start < middle),
    start,
  )
  const high = half(
    blocks.filter((block) => block.start >= middle),
    middle,
  )
  const split = {
    blocks: [...low.blocks, ...high.blocks],
    used: low.used + high.used,
    added: low.added + high.added,
  }
  const whole = { ...blocks[0], start, end: start + size - 1n }
  const added = size - split.used
  const saved = BigInt(split.blocks.length - 1)
  if (added - split.added > cost * saved) return split
  if (barred.some((r) => r.start <= whole.end && r.end >= whole.start)) {
    return split
  }
  return { blocks: [whole], used: split.used, added }
}

function countBlocks(blocks) {
  return blocks.reduce((sum, { start, end }) => sum + end - start + 1n, 0n)
}

/** The IPv4 CIDRs of a mixed list. */
export function ipv4Cidrs(values) {
  return values.filter((cidr) => !cidr.includes(':'))
}

/** Distinct addresses the CIDRs of one IP version cover. */
export function countAddresses(values, version) {
  return countBlocks(
    mergeCidrs(values)
      .map(cidrToRange)
      .filter((range) => range.version === version),
  )
}
