#!/usr/bin/env node
/**
 * Fetch upstream CIDR lists, merge overlapping ranges, and write sing-box
 * source JSON under rules/cidr/. Path .txt files are local-only
 * (`node scripts/extract_rules_to_txt.mjs`).
 *
 * A set reads one source or merges a `sources` array. `"widen": "rdap"`
 * replaces each fetched address with the network it is registered under, so a
 * feed of a few rotating addresses still yields a stable block.
 *
 *   node scripts/update_cidr_rules.mjs
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { isIP } from 'node:net'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  cidrToRange,
  ipToBigInt,
  mergeCidrs,
  parseCidr,
  rangeToCidrs,
} from './cidr.mjs'
import { defaultRulesDir } from './compose_rules.mjs'

const userAgent = 'wormhole-cidr-update'
const sourcesPath = join(defaultRulesDir, 'cidr', 'sources.json')
// ARIN redirects RDAP queries for other registries' space to them.
const rdapUrl = 'https://rdap.arin.net/registry/ip/'
// Largest registered network `widen: "rdap"` may expand an address to.
const rdapMaxPrefix = { 4: 12, 6: 29 }

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'))
}

function asArray(value) {
  if (value == null) return []
  return Array.isArray(value) ? value : [value]
}

function getPath(obj, path) {
  return path.split('.').reduce((cur, key) => cur?.[key], obj)
}

function arinValue(node) {
  if (node == null) return null
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (typeof node === 'object' && '$' in node) return String(node.$)
  return null
}

function parseIpRange(text) {
  const raw = String(text || '').trim()
  const dash = raw.split(/\s*-\s*/)
  if (dash.length === 2 && isIP(dash[0]) && isIP(dash[1])) {
    const version = isIP(dash[0])
    if (version !== isIP(dash[1])) return []
    const bits = version === 6 ? 128 : 32
    const start = ipToBigInt(dash[0], version)
    const end = ipToBigInt(dash[1], version)
    if (end < start) return []
    return rangeToCidrs(start, end, bits)
  }
  const parsed = parseCidr(raw)
  return parsed ? [`${parsed.address}/${parsed.prefix}`] : []
}

function collectCidrStrings(value, out = []) {
  if (value == null) return out
  if (typeof value === 'string' || typeof value === 'number') {
    out.push(...parseIpRange(String(value)))
    return out
  }
  if (Array.isArray(value)) {
    for (const item of value) collectCidrStrings(item, out)
    return out
  }
  if (typeof value === 'object') {
    for (const item of Object.values(value)) collectCidrStrings(item, out)
  }
  return out
}

export function extractJsonPaths(payload, paths) {
  const cidrs = []
  for (const path of paths || []) {
    collectCidrStrings(getPath(payload, path), cidrs)
  }
  return cidrs
}

export function extractAwsIpRanges(payload, service) {
  const cidrs = []
  for (const row of payload.prefixes || []) {
    if (row.service === service && row.ip_prefix) cidrs.push(row.ip_prefix)
  }
  for (const row of payload.ipv6_prefixes || []) {
    if (row.service === service && row.ipv6_prefix) cidrs.push(row.ipv6_prefix)
  }
  return cidrs
}

export function extractCidrText(text) {
  const cidrs = []
  for (const line of String(text).split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue
    const first = trimmed.split(/[,\s]/)[0]
    cidrs.push(...parseIpRange(first))
  }
  return cidrs
}

function extractArinNet(node, cidrs) {
  const cidrLength =
    arinValue(node?.cidrLength) ||
    arinValue(node?.netBlocks?.netBlock?.cidrLength)
  const start =
    arinValue(node?.startAddress) ||
    arinValue(node?.['@startAddress']) ||
    arinValue(node?.netBlocks?.netBlock?.startAddress)
  const end = arinValue(node?.endAddress) || arinValue(node?.['@endAddress'])
  if (start && cidrLength) {
    cidrs.push(...parseIpRange(`${start}/${cidrLength}`))
    return
  }
  if (start && end) {
    cidrs.push(...parseIpRange(`${start} - ${end}`))
    return
  }
  for (const block of asArray(node?.netBlocks?.netBlock)) {
    extractArinNet(block, cidrs)
  }
}

export function extractArinOrg(payload) {
  const cidrs = []
  const nets = payload?.nets || payload
  for (const net of asArray(nets?.net)) extractArinNet(net, cidrs)
  for (const net of asArray(nets?.netRef)) extractArinNet(net, cidrs)
  if (!cidrs.length) collectCidrStrings(payload, cidrs)
  return cidrs
}

function ripeAttr(object, name) {
  const attrs = object?.attributes?.attribute || object?.attribute || []
  for (const attr of asArray(attrs)) {
    if (attr.name === name || attr['@name'] === name) {
      return attr.value || attr['@value'] || arinValue(attr)
    }
  }
  return null
}

export function extractRipeOrg(payload) {
  const cidrs = []
  const objects = payload?.objects?.object || payload?.object || []
  for (const object of asArray(objects)) {
    const type = object.type || object['@type']
    if (type === 'inetnum') {
      cidrs.push(...parseIpRange(ripeAttr(object, 'inetnum')))
    } else if (type === 'inet6num') {
      cidrs.push(...parseIpRange(ripeAttr(object, 'inet6num')))
    }
  }
  if (!cidrs.length) collectCidrStrings(payload, cidrs)
  return cidrs
}

const documentationCidrs = [
  '192.0.2.0/24',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '2001:2::/48',
  '2001:10::/28',
  '2001:db8::/32',
  '2002::/16',
]

function isDocumentationCidr(cidr) {
  const range = cidrToRange(cidr)
  if (!range) return true
  return documentationCidrs.some((doc) => {
    const docRange = cidrToRange(doc)
    return (
      docRange &&
      range.version === docRange.version &&
      range.start >= docRange.start &&
      range.end <= docRange.end
    )
  })
}

export function extractVultrGeofeed(payload) {
  const cidrs = []
  const rows = Array.isArray(payload)
    ? payload
    : payload?.prefixes || payload?.subnets || payload?.data || []
  for (const row of asArray(rows)) {
    if (typeof row === 'string') {
      cidrs.push(...parseIpRange(row.split(/[,\s]/)[0]))
      continue
    }
    const subnet =
      row?.subnet || row?.ip_prefix || row?.prefix || row?.cidr || row?.ip
    if (subnet) cidrs.push(...parseIpRange(String(subnet)))
  }
  const extracted =
    !cidrs.length && typeof payload === 'string'
      ? extractCidrText(payload)
      : cidrs
  return extracted.filter((cidr) => !isDocumentationCidr(cidr))
}

const fetchCache = new Map()

async function fetchBody(url, extraHeaders = {}) {
  if (fetchCache.has(url)) return fetchCache.get(url)
  const response = await fetch(url, {
    headers: {
      'User-Agent': userAgent,
      Accept: 'application/json, text/plain, */*',
      ...extraHeaders,
    },
  })
  if (!response.ok) {
    throw new Error(`${url}: HTTP ${response.status}`)
  }
  const body = await response.text()
  fetchCache.set(url, body)
  return body
}

function parseMaybeJson(text) {
  const trimmed = text.trim()
  if (!trimmed) return trimmed
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return JSON.parse(trimmed)
  }
  return trimmed
}

async function extractSet(entry) {
  const source = entry.source
  if (source === 'json-paths') {
    const payload = JSON.parse(await fetchBody(entry.url))
    return extractJsonPaths(payload, entry.paths)
  }
  if (source === 'json-ips') {
    return collectCidrStrings(JSON.parse(await fetchBody(entry.url)))
  }
  if (source === 'aws-ip-ranges') {
    const payload = JSON.parse(await fetchBody(entry.url))
    return extractAwsIpRanges(payload, entry.service)
  }
  if (source === 'cidr-text') {
    return extractCidrText(await fetchBody(entry.url))
  }
  if (source === 'arin-org') {
    const body = await fetchBody(entry.url, { Accept: 'application/json' })
    let payload
    try {
      payload = JSON.parse(body)
    } catch {
      const jsonUrl = entry.url.endsWith('.json')
        ? entry.url
        : `${entry.url}.json`
      payload = JSON.parse(
        await fetchBody(jsonUrl, { Accept: 'application/json' }),
      )
    }
    return extractArinOrg(payload)
  }
  if (source === 'ripe-org') {
    const payload = JSON.parse(await fetchBody(entry.url))
    return extractRipeOrg(payload)
  }
  if (source === 'vultr-geofeed') {
    const body = parseMaybeJson(await fetchBody(entry.url))
    let cidrs =
      typeof body === 'string'
        ? extractCidrText(body)
        : extractVultrGeofeed(body)
    if (!cidrs.length && entry.url.includes('?json')) {
      const fallback = entry.url.replace(/\?json.*/, '?text')
      cidrs = extractCidrText(await fetchBody(fallback))
    }
    return cidrs
  }
  throw new Error(`unknown source type: ${source}`)
}

/**
 * Expand each CIDR to the network it is registered under (RDAP), one lookup
 * per network. Refuses networks larger than `rdapMaxPrefix`.
 */
export async function widenRdap(cidrs, label = 'widen') {
  const nets = []
  for (const cidr of cidrs) {
    const seed = cidrToRange(cidr)
    if (!seed) continue
    const covered = nets.some(
      (net) =>
        net.version === seed.version &&
        seed.start >= net.start &&
        seed.end <= net.end,
    )
    if (covered) continue
    const address = cidr.split('/')[0]
    const rdap = JSON.parse(
      await fetchBody(`${rdapUrl}${address}`, {
        Accept: 'application/rdap+json, application/json',
      }),
    )
    if (!rdap.startAddress || !rdap.endAddress) {
      throw new Error(`${label}: RDAP has no range for ${address}`)
    }
    const start = ipToBigInt(rdap.startAddress, seed.version)
    const end = ipToBigInt(rdap.endAddress, seed.version)
    const maxPrefix = rdapMaxPrefix[seed.version]
    if (end - start + 1n > 1n << BigInt(seed.bits - maxPrefix)) {
      throw new Error(
        `${label}: ${address} is registered as ${rdap.startAddress} - ${rdap.endAddress} (${rdap.handle}), larger than /${maxPrefix}`,
      )
    }
    nets.push({ ...seed, start, end })
    const block = rangeToCidrs(start, end, seed.bits).join(' ')
    process.stdout.write(`  widen ${address} → ${block} (${rdap.handle})\n`)
  }
  return [
    ...cidrs,
    ...nets.flatMap((net) => rangeToCidrs(net.start, net.end, net.bits)),
  ]
}

function existingCount(path) {
  if (!existsSync(path)) return 0
  try {
    const payload = readJson(path)
    return (payload.rules || []).reduce(
      (sum, rule) => sum + (rule.ip_cidr || []).length,
      0,
    )
  } catch {
    return 0
  }
}

export async function updateCidrRules({
  rulesDir = defaultRulesDir,
  sourcesFile = sourcesPath,
} = {}) {
  const config = readJson(sourcesFile)
  const sets = config.sets || []
  if (!sets.length) throw new Error('no sets in sources.json')

  const summaries = []
  for (const entry of sets) {
    if (!entry.path) throw new Error('set is missing path')
    const extracted = []
    for (const source of entry.sources ? asArray(entry.sources) : [entry]) {
      let cidrs = await extractSet(source)
      if (!cidrs.length) {
        throw new Error(`${entry.path}: ${source.url} returned 0 prefixes`)
      }
      if (source.widen === 'rdap') {
        cidrs = await widenRdap(cidrs, entry.path)
      } else if (source.widen) {
        throw new Error(`${entry.path}: unknown widen: ${source.widen}`)
      }
      extracted.push(...cidrs)
    }
    const merged = mergeCidrs(extracted)
    const outPath = join(rulesDir, 'cidr', `${entry.path}.json`)
    const before = existingCount(outPath)
    mkdirSync(dirname(outPath), { recursive: true })
    writeFileSync(
      outPath,
      `${JSON.stringify({ version: 4, rules: [{ ip_cidr: merged }] }, null, 2)}\n`,
    )
    summaries.push({
      path: entry.path,
      before,
      after: merged.length,
    })
    process.stdout.write(
      `${entry.path}: ${before} → ${merged.length} prefixes\n`,
    )
  }

  return summaries
}

function isCli() {
  const entry = process.argv[1]
  if (!entry) return false
  return import.meta.url === pathToFileURL(entry).href
}

if (isCli()) {
  try {
    await updateCidrRules()
  } catch (err) {
    console.error(`error: ${err.message}`)
    process.exit(1)
  }
}
