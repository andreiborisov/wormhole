#!/usr/bin/env node
/**
 * Show what each `route_cost` would do to a profile's routes: how many are
 * left, and how much space they take in that no routed set lists. Use it to
 * pick `route_cost` in rules/profiles/<name>.json. Sets in its
 * `route_exclude` get no routes, so they are left out here too.
 *
 * --country also counts how much of the added space is registered in a
 * country (RIPEstat), e.g. ru for services that should stay off the VPN.
 *
 *   node scripts/compare_route_costs.mjs --profile ru
 *   node scripts/compare_route_costs.mjs --profile ru --country ru
 */
import { parseArgs } from 'node:util'
import { compressCidrs, countAddresses, routeCostUnit } from './cidr.mjs'
import { composeRules, loadProfile } from './compose_rules.mjs'

const costs = {
  4: [0, 256, 1024, 4096, 8192, 16384, 32768, 65536, 262144],
  6: [0, 1, 16, 256, 4096, 16384, 65536],
}
const ripeUrl = 'https://stat.ripe.net/data/country-resource-list/data.json'

async function countryCidrs(country) {
  const response = await fetch(
    `${ripeUrl}?v4_format=prefix&resource=${encodeURIComponent(country)}`,
  )
  if (!response.ok) throw new Error(`${ripeUrl}: HTTP ${response.status}`)
  const { ipv4, ipv6 } = (await response.json()).data.resources
  return [...ipv4, ...ipv6]
}

const { values: opts } = parseArgs({
  options: { profile: { type: 'string' }, country: { type: 'string' } },
})
if (!opts.profile) {
  console.error(
    'Usage: node scripts/compare_route_costs.mjs --profile <name> [--country <code>]',
  )
  process.exit(1)
}

const { route_cost: current = {}, route_exclude: exclude } = loadProfile(
  opts.profile,
)
const { include_cidrs: listed } = composeRules({
  profile: opts.profile,
  exclude,
})
const country = opts.country ? await countryCidrs(opts.country) : null

for (const version of [4, 6]) {
  const family = `ipv${version}`
  const count = (cidrs) =>
    Number(countAddresses(cidrs, version) / routeCostUnit[version])
  const listedCount = count(listed)
  const rows = [...new Set([...costs[version], current[family] || 0])]
    .sort((a, b) => a - b)
    .map((cost) => {
      const routes = compressCidrs(listed, {
        routeCost: { [family]: cost },
      }).filter((cidr) => cidr.includes(':') === (version === 6))
      const added = count(routes) - listedCount
      return {
        route_cost: cost,
        routes: routes.length,
        added,
        'added %': Number(((100 * added) / (listedCount || 1)).toFixed(2)),
        // |A and B| = |A| + |B| - |A or B|, before and after compression.
        ...(country && {
          [`added in ${opts.country}`]:
            added -
            count([...routes, ...country]) +
            count([...listed, ...country]),
        }),
        current: cost === (current[family] || 0) ? '<' : '',
      }
    })
  console.log(
    `${family}: ${listedCount} ${version === 6 ? '/48s' : 'addresses'} listed`,
  )
  console.table(rows)
}
