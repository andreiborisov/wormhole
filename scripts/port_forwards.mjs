#!/usr/bin/env node
/**
 * Validate one host's port forwards and resolve each to the AWG address of
 * its target device.
 *
 *   node scripts/port_forwards.mjs resolve < payload.json
 *   node scripts/port_forwards.mjs --self-check
 *
 * A forward opens ports on this host (the public node) and DNATs them to a
 * device's tunnel IP on the node its tunnel enters (`via`, default this
 * host). When `via` is another node, the traffic crosses the node link
 * `link-<via>`. The device keeps its usual outbound routing, so trackers see
 * this host only when it is the entry node or the key's exit.
 *
 * Payload:
 *   host           this host (the public node)
 *   forwards       [{user, device, policy, ports, protocols?, via?, exit?}]
 *   hosts          inventory host names
 *   user_devices   {user: {devices: [...]}}
 *   nodes          {via: {users, peers, profiles: [{user, device, policy,
 *                  selected_peer, ip}]}} for every via host referenced
 *   links          peers this host has a node link to
 *   service_ports  [{port, label}] this host already listens on
 *
 * Output: {targets, reserved_ports, warnings}
 */
import { pathToFileURL } from 'node:url'

export const PROTOCOLS = ['tcp', 'udp']
export const POLICIES = ['direct', 'full']

function fail(message) {
  throw new Error(message)
}

function nonEmptyString(value, label) {
  if (typeof value !== 'string' || !value.trim()) {
    fail(`${label} must be a non-empty string`)
  }
  return value.trim()
}

/** 51413 | '51413' | '6881-6889' -> {lo, hi, text} */
export function parsePortSpec(spec, label) {
  const text = String(spec).trim()
  const match = /^(\d+)(?:-(\d+))?$/.exec(text)
  if (!match) fail(`${label}: "${spec}" is not a port or a lo-hi range`)
  const lo = Number(match[1])
  const hi = match[2] === undefined ? lo : Number(match[2])
  if (lo < 1 || hi > 65535 || lo > hi) {
    fail(`${label}: "${spec}" must be within 1-65535 with lo <= hi`)
  }
  return { lo, hi, text: lo === hi ? String(lo) : `${lo}-${hi}` }
}

function rangesOverlap(a, b) {
  return a.lo <= b.hi && b.lo <= a.hi
}

function normalizeForward(raw, index, input) {
  const label = `port_forwards[${index}] on ${input.host}`
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    fail(`${label} must be a mapping`)
  }
  const user = nonEmptyString(raw.user, `${label} user`)
  const device = nonEmptyString(raw.device, `${label} device`)
  const registry = input.user_devices?.[user]
  if (!registry) fail(`${label}: user ${user} is not in user_devices`)
  if (!(registry.devices || []).includes(device)) {
    fail(`${label}: ${user} has no device ${device}`)
  }

  const via =
    raw.via === undefined ? input.host : nonEmptyString(raw.via, `${label} via`)
  if (!(input.hosts || []).includes(via)) {
    fail(`${label}: via ${via} is not an inventory host`)
  }
  if (via !== input.host && !(input.links || []).includes(via)) {
    fail(`${label}: no node link from ${input.host} to ${via}`)
  }
  const node = input.nodes?.[via]
  if (!node) fail(`${label}: no facts for via host ${via}`)
  if (!(node.users || []).includes(user)) {
    fail(
      `${label}: ${user} is not in ${via}'s users, so ${device} has no tunnel there`,
    )
  }

  if (raw.policy === undefined) {
    fail(
      `${label}: set policy to direct (the auto/direct key) or full (the strict/full key)`,
    )
  }
  const policy = String(raw.policy)
  if (!POLICIES.includes(policy)) {
    fail(`${label}: policy must be ${POLICIES.join(' or ')}, got ${policy}`)
  }

  const peers = node.peers || []
  let exit = raw.exit
  if (exit === undefined) {
    if (peers.length !== 1) {
      fail(
        `${label}: ${via} has peers ${peers.join(', ')}; set exit to pick the key`,
      )
    }
    exit = peers[0]
  }
  exit = nonEmptyString(exit, `${label} exit`)
  if (!peers.includes(exit)) {
    fail(
      `${label}: exit ${exit} is not one of ${via}'s peers (${peers.join(', ')})`,
    )
  }

  const profile = (node.profiles || []).find(
    (p) =>
      p.user === user &&
      p.device === device &&
      p.policy === policy &&
      p.selected_peer === exit,
  )
  if (!profile?.ip) {
    fail(
      `${label}: no AWG key for ${user}/${device} on ${via} (exit ${exit}, policy ${policy})`,
    )
  }

  const protocolList = raw.protocols === undefined ? PROTOCOLS : raw.protocols
  if (!Array.isArray(protocolList) || protocolList.length === 0) {
    fail(`${label}: protocols must be a non-empty list`)
  }
  const protocols = [
    ...new Set(protocolList.map((p) => String(p).toLowerCase())),
  ].sort()
  for (const protocol of protocols) {
    if (!PROTOCOLS.includes(protocol)) {
      fail(`${label}: protocol ${protocol} is not ${PROTOCOLS.join(' or ')}`)
    }
  }

  if (!Array.isArray(raw.ports) || raw.ports.length === 0) {
    fail(`${label}: ports must be a non-empty list`)
  }
  const ranges = raw.ports.map((spec) => parsePortSpec(spec, `${label} ports`))

  return {
    label: `${user}/${device} via ${via}`,
    user,
    device,
    via,
    exit,
    policy,
    ip: profile.ip,
    protocols,
    ranges,
    link: via === input.host ? null : `link-${via}`,
  }
}

export function resolvePortForwards(input) {
  const host = nonEmptyString(input?.host, 'host')
  const forwards = input.forwards ?? []
  if (!Array.isArray(forwards)) fail(`port_forwards on ${host} must be a list`)
  const entries = forwards.map((raw, index) =>
    normalizeForward(raw, index, { ...input, host }),
  )

  const services = (input.service_ports || []).map((s) => ({
    ...parsePortSpec(s.port, `service port ${s.label}`),
    label: s.label,
  }))
  for (const entry of entries) {
    for (const range of entry.ranges) {
      const clash = services.find((s) => rangesOverlap(range, s))
      if (clash) {
        fail(
          `${entry.label}: port ${range.text} on ${host} is already ${clash.label} (${clash.text})`,
        )
      }
    }
  }

  for (let i = 0; i < entries.length; i++) {
    for (let j = i + 1; j < entries.length; j++) {
      const shared = entries[i].protocols.filter((p) =>
        entries[j].protocols.includes(p),
      )
      if (shared.length === 0) continue
      for (const a of entries[i].ranges) {
        for (const b of entries[j].ranges) {
          if (rangesOverlap(a, b)) {
            fail(
              `${host}: ${shared.join('/')} port ${a.text} of ${entries[i].label} overlaps ${b.text} of ${entries[j].label}`,
            )
          }
        }
      }
    }
  }
  for (const entry of entries) {
    for (let i = 0; i < entry.ranges.length; i++) {
      for (let j = i + 1; j < entry.ranges.length; j++) {
        if (rangesOverlap(entry.ranges[i], entry.ranges[j])) {
          fail(
            `${entry.label}: ports ${entry.ranges[i].text} and ${entry.ranges[j].text} overlap`,
          )
        }
      }
    }
  }

  const warnings = entries
    .filter((e) => e.via !== host && e.exit !== host)
    .map(
      (e) =>
        `${host} forwards to ${e.label}, but that key exits through ${e.exit}: ` +
        `trackers will see ${e.via} or ${e.exit}, not ${host}`,
    )

  const reserved = [
    ...new Set(entries.flatMap((e) => e.ranges.map((r) => r.text))),
  ]
  return {
    targets: entries.map((e) => ({
      user: e.user,
      device: e.device,
      via: e.via,
      exit: e.exit,
      policy: e.policy,
      ip: e.ip,
      protocols: e.protocols,
      ports: e.ranges.map((r) => r.text),
      link: e.link,
    })),
    reserved_ports: reserved,
    warnings,
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(`self-check failed: ${message}`)
}

function throws(fn, pattern, message) {
  try {
    fn()
  } catch (err) {
    assert(pattern.test(err.message), `${message} (got: ${err.message})`)
    return
  }
  throw new Error(`self-check failed: ${message} (no error)`)
}

export function selfCheck() {
  const profile = (via, exit, policy, ip) => ({
    user: 'andrei',
    device: 'ipad',
    policy,
    selected_peer: exit,
    ip,
    via,
  })
  const base = {
    host: 'ru',
    hosts: ['ru', 'fr', 'nl'],
    user_devices: { andrei: { devices: ['ipad', 'slate'] } },
    nodes: {
      ru: {
        users: ['andrei'],
        peers: ['fr', 'nl'],
        profiles: [
          profile('ru', 'fr', 'direct', '10.1.1.10'),
          profile('ru', 'nl', 'direct', '10.1.2.10'),
          profile('ru', 'fr', 'full', '10.1.1.11'),
          { ...profile('ru', 'fr', 'direct', '10.1.1.20'), device: 'slate' },
        ],
      },
      fr: {
        users: ['andrei'],
        peers: ['ru'],
        profiles: [profile('fr', 'ru', 'direct', '10.2.1.10')],
      },
    },
    links: ['fr'],
    service_ports: [
      { port: 22, label: 'ssh' },
      { port: 443, label: 'awg' },
      { port: 51948, label: 'link-fr' },
    ],
  }
  // Most cases are about other fields: default their policy to direct here.
  const run = (forwards, overrides = {}) =>
    resolvePortForwards({
      ...base,
      ...overrides,
      forwards: forwards.map((f) => ({ policy: 'direct', ...f })),
    })

  assert(run([]).targets.length === 0, 'no forwards resolve to nothing')

  const oneHop = run([
    { user: 'andrei', device: 'ipad', exit: 'fr', ports: [51413] },
  ])
  const target = oneHop.targets[0]
  assert(target.ip === '10.1.1.10', 'one hop resolves the direct key IP')
  assert(target.link === null, 'one hop uses no link')
  assert(
    JSON.stringify(target.protocols) === '["tcp","udp"]',
    'protocols default to tcp and udp',
  )
  assert(
    JSON.stringify(oneHop.reserved_ports) === '["51413"]',
    'forwarded ports are reserved',
  )
  assert(oneHop.warnings.length === 0, 'one hop needs no warning')

  assert(
    run([
      {
        user: 'andrei',
        device: 'ipad',
        exit: 'fr',
        policy: 'full',
        ports: ['6881-6889'],
      },
    ]).targets[0].ip === '10.1.1.11',
    'policy picks the full key',
  )
  throws(
    () =>
      resolvePortForwards({
        ...base,
        forwards: [
          { user: 'andrei', device: 'ipad', exit: 'fr', ports: [51413] },
        ],
      }),
    /set policy/,
    'policy has no default',
  )
  throws(
    () => run([{ user: 'andrei', device: 'ipad', ports: [51413] }]),
    /set exit/,
    'a via node with two peers needs exit',
  )

  const twoHop = run(
    [{ user: 'andrei', device: 'ipad', via: 'ru', exit: 'fr', ports: [51413] }],
    { host: 'fr', links: ['ru'], service_ports: [] },
  )
  assert(
    twoHop.targets[0].ip === '10.1.1.10',
    'two hops resolve the key on the via node',
  )
  assert(twoHop.targets[0].link === 'link-ru', 'two hops name the link')
  assert(twoHop.warnings.length === 0, 'the exit node needs no warning')
  throws(
    () =>
      run([{ user: 'andrei', device: 'ipad', via: 'ru', ports: [51413] }], {
        host: 'fr',
        links: ['ru'],
      }),
    /set exit/,
    'two hops still need exit when the via node has two peers',
  )
  const viaFr = run([
    { user: 'andrei', device: 'ipad', via: 'fr', ports: [51414] },
  ])
  assert(
    viaFr.targets[0].ip === '10.2.1.10',
    'two hops resolve on the via node',
  )
  assert(viaFr.targets[0].link === 'link-fr', 'two hops name the link')
  assert(viaFr.warnings.length === 0, 'the via node exits through this host')

  const exitElsewhere = run(
    [{ user: 'andrei', device: 'ipad', via: 'ru', exit: 'fr', ports: [51413] }],
    { host: 'nl', links: ['ru'], service_ports: [] },
  )
  assert(
    exitElsewhere.warnings.length === 1,
    'a public node that is neither entry nor exit gets a warning',
  )
  throws(
    () => run([{ user: 'andrei', device: 'ipad', via: 'nl', ports: [1] }]),
    /no node link/,
    'two hops need a link',
  )

  throws(
    () => run([{ user: 'andrei', device: 'ipad', exit: 'fr', ports: [22] }]),
    /already ssh/,
    'service ports are refused',
  )
  throws(
    () =>
      run([
        { user: 'andrei', device: 'ipad', exit: 'fr', ports: ['51900-51999'] },
      ]),
    /already link-fr/,
    'link ports are refused',
  )
  throws(
    () =>
      run([
        { user: 'andrei', device: 'ipad', exit: 'fr', ports: ['6881-6889'] },
        {
          user: 'andrei',
          device: 'slate',
          exit: 'fr',
          protocols: ['tcp'],
          ports: [6885],
        },
      ]),
    /overlaps/,
    'overlapping ports on one protocol are refused',
  )
  run([
    {
      user: 'andrei',
      device: 'ipad',
      exit: 'fr',
      protocols: ['udp'],
      ports: [6885],
    },
    {
      user: 'andrei',
      device: 'ipad',
      exit: 'nl',
      protocols: ['tcp'],
      ports: [6885],
    },
  ])

  for (const bad of [0, 70000, '10-5', 'abc', '1-2-3']) {
    throws(
      () => run([{ user: 'andrei', device: 'ipad', exit: 'fr', ports: [bad] }]),
      /ports/,
      `port ${bad} is refused`,
    )
  }
  throws(
    () =>
      run([
        {
          user: 'andrei',
          device: 'ipad',
          exit: 'fr',
          protocols: ['sctp'],
          ports: [1],
        },
      ]),
    /protocol/,
    'unknown protocols are refused',
  )
  throws(
    () => run([{ user: 'ivan', device: 'ipad', exit: 'fr', ports: [1] }]),
    /user_devices/,
    'unknown users are refused',
  )
  throws(
    () => run([{ user: 'andrei', device: 'tv', exit: 'fr', ports: [1] }]),
    /no device/,
    'unknown devices are refused',
  )
  throws(
    () =>
      run([{ user: 'andrei', device: 'ipad', exit: 'fr', ports: [1] }], {
        nodes: { ...base.nodes, ru: { ...base.nodes.ru, users: [] } },
      }),
    /not in ru's users/,
    'users must be allowed on the via node',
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
  'Usage: node scripts/port_forwards.mjs resolve < payload.json\n' +
  '       node scripts/port_forwards.mjs --self-check\n'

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
    if (args[0] !== 'resolve') {
      process.stderr.write(USAGE)
      process.exit(1)
    }
    const raw = (await readStdin()).trim()
    if (!raw) throw new Error('stdin JSON payload is required')
    process.stdout.write(
      `${JSON.stringify(resolvePortForwards(JSON.parse(raw)))}\n`,
    )
  } catch (err) {
    console.error(`error: ${err.message}`)
    process.exit(1)
  }
}
