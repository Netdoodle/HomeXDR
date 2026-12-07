import { describe, expect, it } from 'vitest'
import type { StorylineEdge, StorylineNode } from '../api/types'
import { addBranchPagers, buildElkGraph, collapsedView, groupId, groupSiblings, hasLoadedChildren, importantNodes, initialOpen, isDimmed, mergeStoryline, orderChildren, othersId, PAGE_SIZE, pagerId, processView, tacticLabel, tacticList, withoutCrossProcess } from './storyline'
import type { Storyline } from '../api/types'

function node(id: string, parent = '', extra: Partial<StorylineNode> = {}): StorylineNode {
  return {
    entity_id: id,
    pid: 1,
    name: `${id}.exe`,
    executable: '',
    command_line: '',
    user: '',
    start: null,
    end: null,
    exit_code: null,
    signed: null,
    integrity_level: '',
    parent_entity_id: parent,
    depth: 0,
    focus: false,
    root: false,
    context: false,
    outside: false,
    stub: false,
    alert_count: 0,
    max_severity: '',
    tactics: [],
    event_counts: { network: 0, file: 0, registry: 0, dns: 0, library: 0 },
    ...extra,
  }
}

const edge = (from: string, to: string, kind: StorylineEdge['kind'] = 'parent'): StorylineEdge => ({ from, to, kind, at: null, event_id: '', detail: '' })

describe('tactics', () => {
  it('prettifies slugs', () => {
    expect(tacticLabel('privilege-escalation')).toBe('Privilege Escalation')
    expect(tacticLabel('some-new-thing')).toBe('Some New Thing')
  })
  it('lists tactics present, sorted by label', () => {
    const nodes = [node('a', '', { tactics: ['persistence', 'defense-evasion'] }), node('b')]
    const alerts = [{ id: '1', title: '', severity: 'low' as const, status: 'new' as const, first_seen: '', last_seen: '', entity_id: 'b', tactics: ['persistence', 'execution'] }]
    expect(tacticList({ nodes, alerts }).map((t) => t.slug)).toEqual(['defense-evasion', 'execution', 'persistence'])
  })
  it('dims only when the selection is partial', () => {
    const all = ['persistence', 'execution']
    const n = node('a', '', { tactics: ['execution'] })
    expect(isDimmed(n, new Set(all), all)).toBe(false)
    expect(isDimmed(n, new Set(['persistence']), all)).toBe(true)
    expect(isDimmed(n, new Set(['execution']), all)).toBe(false)
    expect(isDimmed(n, new Set(), all)).toBe(true)
    expect(isDimmed(n, new Set(), [])).toBe(false)
  })
})

describe('views', () => {
  const nodes = [node('r'), node('a', 'r'), node('f', 'a'), node('c', 'f'), node('sib', 'a'), node('x')]
  const edges = [edge('r', 'a'), edge('a', 'f'), edge('f', 'c'), edge('a', 'sib'), edge('x', 'c', 'remote_thread')]
  it('process view keeps ancestors and descendants of the focus only', () => {
    const v = processView({ nodes, edges }, 'f')
    expect(v.nodes.map((n) => n.entity_id).sort()).toEqual(['a', 'c', 'f', 'r'])
    expect(v.edges.every((e) => e.kind === 'parent')).toBe(true)
    expect(v.edges).toHaveLength(3)
  })
  it('can drop cross-process edges', () => {
    expect(withoutCrossProcess({ nodes, edges }).edges).toHaveLength(4)
  })
})

describe('groupSiblings', () => {
  const kids = (n: number, extra: Partial<StorylineNode> = {}) => Array.from({ length: n }, (_, i) => node(`k${i}`, 'p', { name: 'conhost.exe', ...extra }))
  const parent = node('p', '', { root: true })
  const link = (ns: StorylineNode[]) => ns.map((k) => edge('p', k.entity_id))

  it('collapses more than five identical siblings', () => {
    const ks = kids(6)
    const { items, edges } = groupSiblings({ nodes: [parent, ...ks], edges: link(ks) })
    expect(items).toHaveLength(2)
    expect(items[1].id).toBe(groupId('p', 'conhost.exe'))
    expect(items[1].members).toHaveLength(6)
    expect(edges).toHaveLength(1)
    expect(edges[0].to).toBe(items[1].id)
  })
  it('keeps exactly five', () => {
    const ks = kids(5)
    expect(groupSiblings({ nodes: [parent, ...ks], edges: link(ks) }).items).toHaveLength(6)
  })
  it('does not group nodes with alerts', () => {
    const ks = kids(7, { alert_count: 1 })
    expect(groupSiblings({ nodes: [parent, ...ks], edges: link(ks) }).items).toHaveLength(8)
  })
  it('honours expanded groups', () => {
    const ks = kids(6)
    const r = groupSiblings({ nodes: [parent, ...ks], edges: link(ks) }, new Set([groupId('p', 'conhost.exe')]))
    expect(r.items).toHaveLength(7)
  })
})

describe('buildElkGraph', () => {
  it('builds a left-to-right layered graph and skips dangling edges', () => {
    const items = [node('a'), node('b')].map((n) => ({ id: n.entity_id, node: n }))
    const g = buildElkGraph(items, [edge('a', 'b'), edge('a', 'zzz')])
    expect(g.layoutOptions['elk.direction']).toBe('RIGHT')
    expect(g.layoutOptions['elk.edgeRouting']).toBe('ORTHOGONAL')
    expect(g.children).toHaveLength(2)
    expect(g.edges).toHaveLength(1)
  })
})

describe('opening and closing branches', () => {
  // ctx -> root -> a -> a1 -> focus ; root -> b -> b1 ; root -> t (task launch from b) ; a1 accesses out
  const nodes = [
    node('ctx', '', { context: true }),
    node('root', 'ctx', { root: true }),
    node('a', 'root'),
    node('a1', 'a'),
    node('focus', 'a1', { focus: true }),
    node('b', 'root'),
    node('b1', 'b'),
    node('t', 'svc'),
    node('out', '', { outside: true }),
  ]
  const edges = [
    edge('ctx', 'root'),
    edge('root', 'a'),
    edge('a', 'a1'),
    edge('a1', 'focus'),
    edge('root', 'b'),
    edge('b', 'b1'),
    edge('b', 't', 'scheduled_task'),
    edge('a1', 'out', 'process_access'),
  ]
  const data = { nodes, edges, focus_entity_id: 'focus' }

  it('starts with the root, its children and the path to the focus open', () => {
    const open = initialOpen(data)
    expect([...open].sort()).toEqual(['a', 'a1', 'ctx', 'root'])
    const v = collapsedView(data, open)
    expect(v.nodes.map((n) => n.entity_id).sort()).toEqual(['a', 'a1', 'b', 'ctx', 'focus', 'out', 'root'])
    // b is closed with b1 and the task-launched t below it.
    expect(v.hidden.get('b')).toBe(2)
    expect(v.hidden.has('a')).toBe(false)
  })

  it('opens and closes a branch', () => {
    const open = initialOpen(data)
    open.add('b')
    expect(collapsedView(data, open).nodes.map((n) => n.entity_id)).toContain('t')
    open.delete('a')
    const v = collapsedView(data, open)
    expect(v.nodes.map((n) => n.entity_id)).not.toContain('focus')
    // An outside process goes away with the process it is linked to.
    expect(v.nodes.map((n) => n.entity_id)).not.toContain('out')
    expect(v.hidden.get('a')).toBe(2)
  })

  it('knows which processes have loaded children', () => {
    expect(hasLoadedChildren({ nodes, edges }, 'b')).toBe(true)
    expect(hasLoadedChildren({ nodes, edges }, 'b1')).toBe(false)
    // A cross-process edge is not a child.
    expect(hasLoadedChildren({ nodes, edges: [edge('x', 'y', 'remote_thread')] }, 'x')).toBe(false)
  })

  it('merges a deeper branch loaded later', () => {
    const base: Storyline = {
      host_id: 'h', hostname: 'h', focus_entity_id: 'focus', root_entity_id: 'root', truncated: false,
      nodes: [node('root', '', { root: true }), node('b1', 'root', { more: true })],
      edges: [edge('root', 'b1')],
      alerts: [],
    }
    const add: Storyline = {
      ...base,
      focus_entity_id: 'b1',
      nodes: [node('root', '', { root: true }), node('b1', 'root', { focus: true, more: false }), node('c', 'b1', { more: true })],
      edges: [edge('root', 'b1'), edge('b1', 'c')],
      alerts: [{ id: 'al', title: '', severity: 'high', status: 'new', first_seen: '', last_seen: '', entity_id: 'c', tactics: [] }],
    }
    const m = mergeStoryline(base, add)
    expect(m.focus_entity_id).toBe('focus')
    expect(m.nodes.map((n) => n.entity_id)).toEqual(['root', 'b1', 'c'])
    expect(m.nodes.find((n) => n.entity_id === 'b1')).toMatchObject({ more: false, focus: false })
    expect(m.edges).toHaveLength(2)
    expect(m.alerts.map((a) => a.id)).toEqual(['al'])
  })
})

describe('folding quiet children', () => {
  // root has 10 children; c3 leads to the focus, c7 has an alert, the rest are quiet.
  const kids = Array.from({ length: 10 }, (_, i) => node(`c${i}`, 'root', { name: `tool${i}.exe` }))
  kids[7] = node('c7', 'root', { name: 'tool7.exe', alert_count: 1 })
  const nodes = [node('root', '', { root: true }), ...kids, node('focus', 'c3', { focus: true })]
  const edges = [...kids.map((k) => edge('root', k.entity_id)), edge('c3', 'focus')]

  it('keeps the way to the focus and to alerts', () => {
    expect([...importantNodes({ nodes, edges })].sort()).toEqual(['c3', 'c7', 'focus', 'root'])
  })

  it('folds the other children into one item', () => {
    const { items, edges: out } = groupSiblings({ nodes, edges }, new Set(), importantNodes({ nodes, edges }))
    const ids = items.map((i) => i.id)
    expect(ids).toEqual(['root', othersId('root'), 'c3', 'c7', 'focus'])
    const others = items.find((i) => i.others)
    expect(others?.members).toHaveLength(8)
    expect(out.filter((e) => e.from === 'root').map((e) => e.to).sort()).toEqual(['c3', 'c7', othersId('root')].sort())
  })

  it('opens the group a page at a time, and shows all without a keep set', () => {
    const keep = importantNodes({ nodes, edges })
    // 8 quiet children: 5 shown, 3 behind a "+" item.
    const opened = groupSiblings({ nodes, edges }, new Set([othersId('root')]), keep)
    expect(opened.items).toHaveLength(4 + PAGE_SIZE + 1)
    const pager = opened.items.find((i) => i.pager)
    expect(pager?.pager).toEqual({ key: othersId('root'), parent: 'root', remaining: 3 })
    expect(opened.edges.some((e) => e.from === 'root' && e.to === pager?.id)).toBe(true)
    // Another page leaves nothing behind.
    const all = groupSiblings({ nodes, edges }, new Set([othersId('root')]), keep, true, new Map([[othersId('root'), PAGE_SIZE]]))
    expect(all.items).toHaveLength(12)
    expect(groupSiblings({ nodes, edges }).items).toHaveLength(12)
  })

  it('leaves a parent with few children alone', () => {
    const few = { nodes: nodes.slice(0, 4), edges: edges.slice(0, 3) }
    expect(groupSiblings(few, new Set(), new Set(['root'])).items.some((i) => i.others)).toBe(false)
  })
})

describe('collapsedView paging', () => {
  const kids = Array.from({ length: 20 }, (_, i) => `k${i}`)
  const data = {
    nodes: [node('r', '', { root: true }), ...kids.map((k) => node(k, 'r')), ...[node('a', 'r', { alert_count: 1 })]],
    edges: [...kids.map((k) => edge('r', k)), edge('r', 'a')],
  }
  const open = new Set(['r'])
  const keep = new Set(['r', 'a'])

  it('shows the alert child and one page of quiet children', () => {
    const v = collapsedView(data, open, { keep, more: new Map() })
    expect(v.nodes.map((n) => n.entity_id).sort()).toEqual(['a', 'k0', 'k1', 'k2', 'k3', 'k4', 'r'])
    expect(v.paged.get('r')).toBe(20 - PAGE_SIZE)
  })

  it('shows another page per click and stops when little is left', () => {
    const v = collapsedView(data, open, { keep, more: new Map([['r', 10]]) })
    expect(v.nodes.length).toBe(1 + 1 + 15)
    expect(v.paged.get('r')).toBe(5)
    const all = collapsedView(data, open, { keep, more: new Map([['r', 15]]) })
    expect(all.nodes.length).toBe(22)
    expect(all.paged.size).toBe(0)
  })

  it('shows everything without paging options', () => {
    expect(collapsedView(data, open).nodes.length).toBe(22)
  })

  it('keeps each revealed page visible when the children share a name', () => {
    const same = { ...data, nodes: data.nodes.map((n) => (n.entity_id.startsWith('k') ? { ...n, name: 'git.exe' } : n)) }
    const v = collapsedView(same, open, { keep, more: new Map([['r', PAGE_SIZE]]) })
    expect(v.nodes.length).toBe(1 + 1 + 10)
    // Same-name grouping would fold the ten git.exe children into one node.
    expect(groupSiblings(v).items.length).toBeLessThan(v.nodes.length)
    expect(groupSiblings(v, new Set(), undefined, false).items.length).toBe(v.nodes.length)
  })
})

describe('paging opened groups', () => {
  // 194 same-name leaves under one parent, started one second apart in reverse order.
  const t = (s: number) => new Date(Date.UTC(2026, 0, 1, 0, 0, s)).toISOString()
  const n = 194
  const parent = node('p', '', { root: true })
  const kids = Array.from({ length: n }, (_, i) => node(`g${i}`, 'p', { name: 'git.exe', start: t(n - i) }))
  const data = { nodes: [parent, ...kids], edges: kids.map((k) => edge('p', k.entity_id)) }
  const key = groupId('p', 'git.exe')
  const shownKids = (items: { id: string }[]) => items.filter((i) => i.id.startsWith('g'))

  it('folds them into one item until opened', () => {
    const r = groupSiblings(data)
    expect(r.items.map((i) => i.id)).toEqual(['p', key])
    expect(r.items[1].members).toHaveLength(n)
  })

  it('shows the first five by start time and a "+" item with the rest', () => {
    const r = groupSiblings(data, new Set([key]))
    expect(r.items).toHaveLength(1 + PAGE_SIZE + 1)
    // The earliest-started are the last in the input.
    expect(shownKids(r.items).map((i) => i.id)).toEqual(['g193', 'g192', 'g191', 'g190', 'g189'])
    const last = r.items[r.items.length - 1]
    expect(last.pager).toEqual({ key, parent: 'p', remaining: n - PAGE_SIZE })
    expect(last.id).toBe(pagerId(key))
    // One edge per shown child plus one to the "+" item.
    expect(r.edges).toHaveLength(PAGE_SIZE + 1)
    expect(r.edges.filter((e) => e.to === last.id)).toHaveLength(1)
  })

  it('shows five more per click until all are shown', () => {
    const page2 = groupSiblings(data, new Set([key]), undefined, true, new Map([[key, PAGE_SIZE]]))
    expect(shownKids(page2.items)).toHaveLength(2 * PAGE_SIZE)
    expect(page2.items.find((i) => i.pager)?.pager?.remaining).toBe(n - 2 * PAGE_SIZE)
    const all = groupSiblings(data, new Set([key]), undefined, true, new Map([[key, n - PAGE_SIZE]]))
    expect(shownKids(all.items)).toHaveLength(n)
    expect(all.items.some((i) => i.pager)).toBe(false)
    // One left over is shown rather than swapped for a "+" item.
    const oneLeft = groupSiblings(data, new Set([key]), undefined, true, new Map([[key, n - PAGE_SIZE - 1]]))
    expect(shownKids(oneLeft.items)).toHaveLength(n)
    expect(oneLeft.items.some((i) => i.pager)).toBe(false)
    const twoLeft = groupSiblings(data, new Set([key]), undefined, true, new Map([[key, n - PAGE_SIZE - 2]]))
    expect(twoLeft.items.find((i) => i.pager)?.pager?.remaining).toBe(2)
  })

  it('never regroups the shown members of an opened group', () => {
    const r = groupSiblings(data, new Set([key]), undefined, true, new Map([[key, 20]]))
    expect(r.items.some((i) => i.members)).toBe(false)
  })
})

describe('branch paging order and counts', () => {
  const t = (s: number) => new Date(Date.UTC(2026, 0, 1, 0, 0, s)).toISOString()
  // root has 30 quiet children (started in reverse order), one alerted child and the
  // focus path a -> focus, both started after every quiet one.
  const quiet = Array.from({ length: 30 }, (_, i) => node(`q${i}`, 'root', { start: t(100 - i) }))
  const nodes = [
    node('root', '', { root: true, start: t(0) }),
    ...quiet,
    node('al', 'root', { alert_count: 2, start: t(500) }),
    node('a', 'root', { start: t(600) }),
    node('focus', 'a', { focus: true, start: t(700) }),
  ]
  const edges = [...nodes.slice(1, -1).map((k) => edge('root', k.entity_id)), edge('a', 'focus')]
  const data = { nodes, edges }
  const keep = importantNodes(data)
  const open = new Set(['root', 'a'])

  it('shows alert and focus paths first, outside the page of five', () => {
    const v = collapsedView(data, open, { keep, more: new Map() })
    // Tree order: root, its important children (by start), the focus under a, then five
    // quiet ones by start time.
    expect(v.nodes.map((n) => n.entity_id)).toEqual(['root', 'al', 'a', 'focus', 'q29', 'q28', 'q27', 'q26', 'q25'])
    expect(v.paged.get('root')).toBe(30 - PAGE_SIZE)
  })

  it('adds one "+" item right after the last shown child, and counts pages', () => {
    const v = collapsedView(data, open, { keep, more: new Map([['root', PAGE_SIZE]]) })
    const g = addBranchPagers(groupSiblings(v, new Set(), undefined, false), v.paged)
    const ids = g.items.map((i) => i.id)
    expect(ids.filter((id) => id.startsWith('q'))).toHaveLength(2 * PAGE_SIZE)
    expect(ids[ids.length - 1]).toBe(pagerId('root'))
    expect(g.items[ids.length - 1].pager).toEqual({ key: 'root', parent: 'root', remaining: 30 - 2 * PAGE_SIZE })
    expect(g.edges.filter((e) => e.from === 'root' && e.to === pagerId('root'))).toHaveLength(1)
    // ELK gets exactly the shown items and the "+" item.
    expect(buildElkGraph(g.items, g.edges).children).toHaveLength(1 + 3 + 2 * PAGE_SIZE + 1)
  })

  it('puts a "+" item between the branch and the next one in tree order', () => {
    const two = {
      nodes: [node('r', '', { root: true }), node('x', 'r'), node('y', 'r'), ...Array.from({ length: 10 }, (_, i) => node(`x${i}`, 'x')), node('y0', 'y')],
      edges: [edge('r', 'x'), edge('r', 'y'), ...Array.from({ length: 10 }, (_, i) => edge('x', `x${i}`)), edge('y', 'y0')],
    }
    const v = collapsedView(two, new Set(['r', 'x', 'y']), { keep: new Set(['r']), more: new Map() })
    const ids = addBranchPagers(groupSiblings(v, new Set(), undefined, false), v.paged).items.map((i) => i.id)
    expect(ids).toEqual(['r', 'x', 'x0', 'x1', 'x2', 'x3', 'x4', pagerId('x'), 'y', 'y0'])
  })

  it('orders children with unknown start times last', () => {
    const byId = new Map([node('a', '', { start: null }), node('b', '', { start: t(5) }), node('c', '', { start: t(1) })].map((n) => [n.entity_id, n]))
    expect(orderChildren(['a', 'b', 'c'], byId, () => false)).toEqual(['c', 'b', 'a'])
    expect(orderChildren(['a', 'b', 'c'], byId, (id) => id === 'a')).toEqual(['a', 'c', 'b'])
  })
})

describe('large storylines stay small for the layout', () => {
  // A 500-node storyline: 300 children under the root (one with an alert) and 198
  // git.exe children under the first of them.
  const nodes = [node('root', '', { root: true }), ...Array.from({ length: 300 }, (_, i) => node(`c${i}`, 'root', { name: `tool${i % 7}.exe` }))]
  nodes[42] = { ...nodes[42], alert_count: 1 }
  for (let i = 0; i < 198; i++) nodes.push(node(`g${i}`, 'c0', { name: 'git.exe' }))
  const edges = nodes.filter((n) => n.parent_entity_id).map((n) => edge(n.parent_entity_id, n.entity_id))
  const data = { nodes, edges }

  const shown = (open: Set<string>, more = new Map<string, number>()) => {
    const c = collapsedView(data, open, { keep: importantNodes(data), more })
    return addBranchPagers(groupSiblings(c, new Set(), undefined, false, more), c.paged)
  }

  it('sends only the visible page to ELK', () => {
    const g = shown(new Set(['root']))
    // root + the alerted child + five quiet + the "+" item.
    expect(buildElkGraph(g.items, g.edges).children).toHaveLength(1 + 1 + PAGE_SIZE + 1)
    // c0 is in the first page: opening it pages its 198 children too.
    const g2 = shown(new Set(['root', 'c0']))
    expect(g2.items.filter((i) => i.pager)).toHaveLength(2)
    expect(g2.items).toHaveLength(1 + 1 + PAGE_SIZE + 1 + PAGE_SIZE + 1)
  })

  it('under Expand all, an opened same-name group pages instead of showing all 198', () => {
    const open = new Set(nodes.map((n) => n.entity_id))
    const key = groupId('c0', 'git.exe')
    const c = collapsedView(data, open)
    const closed = groupSiblings(c, new Set(), undefined, true)
    expect(closed.items.find((i) => i.id === key)?.members).toHaveLength(198)
    const opened = groupSiblings(c, new Set([key]), undefined, true)
    // The group item gives way to five members and a "+" item.
    expect(opened.items.length - closed.items.length).toBe(PAGE_SIZE + 1 - 1)
    expect(opened.items.find((i) => i.pager)?.pager).toEqual({ key, parent: 'c0', remaining: 198 - PAGE_SIZE })
  })
})
