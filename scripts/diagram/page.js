// The interactive map that docker-mermaid.py --html writes. Every name goes in as text (textContent, or drawn by Cytoscape), never as HTML.
'use strict';
(() => {
  const data = JSON.parse(document.getElementById('data').textContent);
  const panel = document.getElementById('panel');
  const nodes = new Map(data.nodes.map(n => [n.id, n]));
  const dark = matchMedia('(prefers-color-scheme: dark)');
  const KINDS = [['images', 'Images', ['image', 'base']], ['volumes', 'Volumes', ['volume', 'disk']], ['keys', 'Keys', ['key']], ['ports', 'Ports', ['port']], ['once', 'Ran once', ['once']]];

  // ---- Where everything goes: a column for each kind, with the containers in the middle. Within a column, close to what it belongs to.
  const COLUMNS = [['base'], ['image'], ['port', 'volume'], ['container', 'once'], ['network', 'internet'], ['key']];
  const X = [-960, -715, -430, 0, 345, 645], GAP = { base: 78, image: 78, volume: 78, container: 72, once: 72, port: 78, network: 78, internet: 88, key: 50 };
  function arrange() {
    const at = new Map(), near = new Map(data.nodes.map(n => [n.id, []]));
    for (const l of data.links) { near.get(l.source).push(l.target); near.get(l.target).push(l.source); }
    const columns = COLUMNS.map(kinds => kinds.flatMap(k => data.nodes.filter(n => n.kind === k)));
    const spread = column => {
      const total = column.reduce((s, n) => s + GAP[n.kind], 0);
      let y = -total / 2;
      for (const n of column) { at.set(n.id, y + GAP[n.kind] / 2); y += GAP[n.kind]; }
    };
    columns.forEach(spread);
    for (let round = 0; round < 24; round++)
      for (const [i, column] of columns.entries()) {
        const middle = n => { const all = near.get(n.id).map(id => at.get(id)).filter(y => y !== undefined); return all.length ? all.reduce((a, b) => a + b, 0) / all.length : at.get(n.id); };
        const want = new Map(column.map(n => [n.id, middle(n)]));
        const group = n => n.kind === 'once' || n.kind === 'volume' ? 1 : 0; // ports above volumes, those that ran once at the bottom, and what is on one encrypted disk together
        column.sort((a, b) => group(a) - group(b) || (a.disk || '').localeCompare(b.disk || '') || want.get(a.id) - want.get(b.id));
        spread(column);
      }
    const x = new Map(columns.flatMap((column, i) => column.map(n => [n.id, X[i]])));
    return id => ({ x: x.get(id), y: at.get(id) });
  }
  const position = arrange();

  const brief = name => data.prefix && name.startsWith(data.prefix) ? name.slice(data.prefix.length + 1) : name; // without the name of the project, which all of them have
  const short = { container: n => [brief(n.name), n.role], once: n => [brief(n.name), n.code ? 'failed' : 'ran once'], network: n => [brief(n.name), n.about], volume: n => [brief(n.name), n.size], image: n => [n.name, n.size], base: n => [n.name, n.size],
    key: n => [n.name], port: n => [n.name, n.user ? 'for ' + n.user : n.who], internet: n => [n.name, 'outgoing only'], disk: n => ['Encrypted disk: ' + n.name] };
  const cy = cytoscape({
    container: document.getElementById('map'), minZoom: 0.08, maxZoom: 3, boxSelectionEnabled: false,
    elements: [
      ...data.nodes.map(n => ({ data: { id: n.id, kind: n.kind, text: short[n.kind](n).filter(Boolean).join('\n').replace(/[/:._-]/g, '$&\u200b'), color: n.color, parent: n.disk || undefined }, classes: n.kind, position: n.kind === 'disk' ? undefined : position(n.id) })),
      ...data.links.map((l, i) => ({ data: { id: 'l' + i, source: l.source, target: l.target, text: l.text || '', color: l.color, bend: Math.max(-420, Math.min(420, (position(l.target)?.y - position(l.source)?.y) * 0.45)) || 40 }, classes: l.kind + (l.writes ? ' writes' : '') })),
    ],
    layout: { name: 'preset', fit: false },
  });

  function paint() {
    const css = getComputedStyle(document.documentElement), v = name => css.getPropertyValue(name).trim(), night = dark.matches;
    const box = (kind, w, h, shape, light, black, border, beside = 14) => ({ selector: 'node.' + kind, style: { width: w, height: h, shape, 'background-color': night ? black : light, 'border-color': border, 'border-width': 2, 'text-max-width': w - beside } });
    cy.style([
      { selector: 'node', style: { label: 'data(text)', color: v('--text'), 'font-size': 15, 'font-family': 'system-ui, Segoe UI, sans-serif', 'text-wrap': 'wrap', 'text-valign': 'center', 'text-halign': 'center' } },
      box('container', 215, 58, 'round-rectangle', '#e0f2fe', '#1e3a52', '#0ea5e9'), box('once', 215, 58, 'round-rectangle', '#f1f5f9', '#1f2937', '#94a3b8'),
      box('network', 250, 68, 'round-hexagon', '#ffffff', '#111a2b', '#888888', 60), box('volume', 200, 62, 'barrel', '#fef9c3', '#3b2f0b', '#d99a06'),
      box('image', 215, 64, 'rectangle', '#cffafe', '#0f3a45', '#06b6d4'), box('base', 215, 64, 'rectangle', '#f0fdff', '#12262d', '#67c5d6'),
      box('key', 250, 38, 'round-tag', '#ecfccb', '#26350f', '#84cc16'), box('port', 215, 64, 'round-rectangle', '#ede9fe', '#2a2350', '#8b5cf6'), box('internet', 170, 66, 'ellipse', '#fee2e2', '#451a1a', '#dc2626'),
      { selector: 'node.once, node.base', style: { 'border-style': 'dashed' } },
      { selector: 'node.network', style: { 'border-color': 'data(color)', 'border-width': 4 } },
      { selector: 'node.disk', style: { shape: 'round-rectangle', 'background-color': '#16a34a', 'background-opacity': 0.1, 'border-color': '#16a34a', 'border-width': 2, 'text-valign': 'top', padding: 16, 'text-max-width': 300 } },
      { selector: 'edge', style: { width: 2, 'line-color': '#94a3b8', 'target-arrow-color': '#94a3b8', 'source-arrow-color': '#94a3b8', 'curve-style': 'straight', opacity: 0.55, 'font-size': 13, color: v('--text'), 'text-background-color': v('--back'), 'text-background-opacity': 0.9, 'text-background-padding': 3, 'text-wrap': 'wrap', 'text-max-width': 220 } },
      { selector: 'edge.runs, edge.built', style: { 'line-color': '#06b6d4', 'target-arrow-color': '#06b6d4' } }, { selector: 'edge.built', style: { width: 4 } },
      { selector: 'edge.keeps, edge.passes', style: { 'line-color': '#d99a06', 'target-arrow-color': '#d99a06', 'source-arrow-color': '#d99a06', 'line-style': 'dashed', 'line-dash-pattern': [12, 6], 'target-arrow-shape': 'triangle' } },
      { selector: 'edge.writes', style: { 'source-arrow-shape': 'triangle' } },
      { selector: 'edge.can, edge.makes', style: { 'line-color': '#84cc16' } }, { selector: 'edge.opens', style: { 'line-color': '#ec70a0', 'target-arrow-color': '#ec70a0', 'target-arrow-shape': 'triangle', width: 4 } },
      { selector: 'edge[color]', style: { 'line-color': 'data(color)', 'target-arrow-color': 'data(color)' } },
      { selector: 'edge.calls, edge.leads, edge.exits', style: { 'line-style': 'dotted', width: 3, 'target-arrow-shape': 'triangle' } },
      { selector: 'edge.calls, edge.passes, edge.opens', style: { 'curve-style': 'unbundled-bezier', 'control-point-distances': 'data(bend)', 'control-point-weights': 0.5, 'source-endpoint': 'inside-to-node', 'target-endpoint': 'outside-to-node' } },
      { selector: '.hidden', style: { display: 'none' } },
      { selector: '.faded', style: { opacity: 0.1 } }, { selector: 'node.disk.faded', style: { opacity: 0.35 } },
      { selector: 'edge.lit', style: { opacity: 1, width: 4, 'z-index': 9 } }, { selector: 'edge.named', style: { label: 'data(text)' } },
      { selector: 'node.chosen', style: { 'border-width': 7, 'border-color': v('--mark') } },
      { selector: 'node.later', style: { opacity: 0.55 } },
    ]);
  }
  paint();
  dark.addEventListener('change', paint);

  // ---- Helpers for the panel.
  const put = (tag, text, className) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (className) e.className = className; return e; };
  const add = (...what) => panel.append(...what);
  const button = (id, text) => { const b = put('button', text || nodes.get(id).name, 'go'); b.type = 'button'; b.addEventListener('click', () => choose(id)); return b; };
  const act = (text, does) => { const b = put('button', text, 'act'); b.type = 'button'; b.addEventListener('click', does); return b; };
  function list(title, items) { // an item: [id or null, what follows it]
    if (!items.length) return;
    const ul = put('ul');
    for (const [id, more] of items) {
      const li = put('li');
      if (id) li.append(button(id));
      if (more) li.append(put(id ? 'div' : 'span', more, id ? 'soft' : ''));
      ul.append(li);
    }
    add(put('h3', title), ul);
  }
  const links = (kind, end, id) => data.links.filter(l => l.kind === kind && l[end] === id);
  const byName = (a, b) => nodes.get(a[0]).name.localeCompare(nodes.get(b[0]).name);

  // ---- What the map shows.
  const shown = Object.fromEntries(KINDS.map(([key]) => [key, true]));
  let chosen = null;
  function visible() { for (const [key, , kinds] of KINDS) for (const k of kinds) cy.nodes('.' + k).toggleClass('hidden', !shown[key]); }
  function fit(what) { const seen = (what || cy.elements()).filter(':visible'); if (seen.length) cy.animate({ fit: { eles: seen, padding: 40 } }, { duration: matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 250 }); }
  function light(some, linked) {
    cy.batch(() => {
      cy.elements().removeClass('faded lit named chosen later');
      if (!some) return;
      cy.elements().addClass('faded');
      some.union(some.parent()).removeClass('faded');
      linked.removeClass('faded').addClass('lit named');
    });
  }

  function everything() {
    chosen = null; light(null); panel.replaceChildren();
    if (!data.nodes.length) { add(put('h2', 'Nothing runs here'), put('p', 'There were no running containers when this page was made.')); return; }
    add(put('h2', 'Everything'), put('p', 'Click something on the map, or here, to see what belongs to it.'), put('p', 'Drag to move, scroll to zoom. Lines are dotted for the network, dashed for files, and solid for images and keys.', 'soft'));
    const named = kind => data.nodes.filter(n => n.kind === kind).map(n => [n.id, n.role || n.about || (kind === 'key' ? n.purpose : null)]).sort(byName);
    list('Containers', named('container')); list('Ran once', named('once')); list('Networks', named('network')); list('Keys', named('key')); list('Images that no running container uses', data.unused.map(u => [null, u]));
    add(put('h3', 'Keep this file private'), put('p', 'It is a map of this system: names, addresses, ports and versions. It has no passwords or keys, only what keys are called.', 'soft'));
  }

  function choose(id) {
    const n = nodes.get(id), me = cy.getElementById(id);
    chosen = id;
    const linked = me.connectedEdges();
    light(n.kind === 'disk' ? me.union(me.children()) : linked.connectedNodes().union(me), linked);
    me.addClass('chosen');
    panel.replaceChildren();
    ({ container, once: container, network, key, image, base: image, volume, port, internet, disk }[n.kind])(n, id);
    panel.append(act('Back to everything', everything));
    panel.scrollTop = 0;
  }

  function container(n, id) {
    add(put('h2', n.name));
    if (n.role) add(put('p', n.role));
    add(put('p', n.state, 'soft'));
    if (n.kind === 'container') add(act('What can this one reach?', () => reach(id)));
    const said = l => `${l.text}, over ${nodes.get(l.net).name}`;
    list('Networks', links('member', 'source', id).map(l => [l.target, [l.text, nodes.get(l.target).about].filter(Boolean).join(' in ')]));
    if (n.without) add(put('h3', 'Networks'), put('p', n.without));
    list('Ports of this computer', links('leads', 'target', id).map(l => [l.source, l.text]));
    list('It calls', links('calls', 'source', id).map(l => [l.target, said(l)]));
    list('It is called by', links('calls', 'target', id).map(l => [l.source, said(l)]));
    list(n.maker ? 'Keys it makes' : 'Keys it can open', [...links('makes', 'source', id), ...links('can', 'source', id)].map(l => [l.target, nodes.get(l.target).purpose]));
    if (n.handed) add(put('p', 'Another container opens these for it, in memory.', 'soft'));
    list('Volumes', links('keeps', 'target', id).map(l => [l.source, l.text]));
    list('Also from outside the container', n.folders.map(f => [null, f]));
    list('Passes on in memory', [...links('opens', 'source', id), ...links('passes', 'source', id)].map(l => [l.target, l.text]));
    list('Gets in memory', [...links('opens', 'target', id), ...links('passes', 'target', id)].map(l => [l.source, l.text]));
    list('Image', links('runs', 'target', id).map(l => [l.source, nodes.get(l.source).size]));
    list('Limits', n.limits.map(l => [null, l]));
  }

  function network(n, id) {
    const members = links('member', 'target', id);
    add(put('h2', n.name), put('p', n.about, 'soft'), put('p', n.talk ? 'Every container in this network can connect to every other one in it.' : 'Containers in this network can\u2019t connect to each other: Docker keeps them apart.'),
      put('p', n.out ? 'Its containers can also connect to addresses outside.' : 'It has no way out.'));
    list('In this network', members.map(l => [l.source, l.text]).sort(byName));
    list('What they use it for', data.links.filter(l => l.kind === 'calls' && l.net === id).map(l => [l.source, `calls ${nodes.get(l.target).name}: ${l.text}`]));
  }

  function key(n, id) {
    add(put('h2', n.name), put('p', n.purpose[0].toUpperCase() + n.purpose.slice(1) + '.'));
    list('Containers that can open it', links('can', 'target', id).map(l => [l.source, nodes.get(l.source).handed ? 'opened for it, in memory' : null]).sort(byName));
    list('Made by', links('makes', 'target', id).map(l => [l.source, null]));
    add(put('p', 'Only the name of the key is in this file.', 'soft'));
  }

  function image(n, id) {
    add(put('h2', n.name), put('p', [n.size, n.old && 'an older build, still in use'].filter(Boolean).join(', '), 'soft'));
    list('Runs in', links('runs', 'source', id).map(l => [l.target, null]).sort(byName));
    list('Built on', links('built', 'target', id).map(l => [l.source, l.text]));
    list('Others are built on it', links('built', 'source', id).map(l => [l.target, l.text]));
  }

  function volume(n, id) {
    add(put('h2', n.name), put('p', n.size, 'soft'));
    if (n.disk) list('On an encrypted disk', [[n.disk, nodes.get(n.disk).use]]);
    list('Used by', links('keeps', 'source', id).map(l => [l.target, l.text]).sort(byName));
  }

  function disk(n, id) {
    add(put('h2', 'Encrypted disk'), put('p', n.name), put('p', n.use, 'soft'));
    list('Volumes on it', data.nodes.filter(v => v.disk === id).map(v => [v.id, v.size]));
  }

  function port(n, id) {
    add(put('h2', n.name), put('p', n.user ? 'For ' + n.user + '.' : null), put('p', 'Can be used ' + n.who + '.', 'soft'));
    list('Leads to', links('leads', 'source', id).map(l => [l.target, l.text]));
  }

  function internet(n, id) {
    add(put('h2', n.name), put('p', 'Outgoing only. What comes in goes through a port of this computer.'));
    list('Can go out', links('exits', 'target', id).map(l => [l.source, l.text]));
  }

  // ---- What a container could connect to: first over its own networks, then through those containers, if someone had taken them over.
  function reach(id) {
    const start = nodes.get(id), found = new Map([[id, { step: 0 }]]), over = new Set(), out = [];
    let edge = [id];
    for (let step = 1; edge.length; step++) {
      const next = [];
      for (const from of edge)
        for (const l of links('member', 'source', from)) {
          const net = nodes.get(l.target);
          over.add(l.target);
          if (!net.talk) continue;
          for (const m of links('member', 'target', l.target))
            if (!found.has(m.source)) { found.set(m.source, { step, by: from, net: l.target }); next.push(m.source); }
        }
      edge = next;
    }
    for (const l of data.links.filter(l => l.kind === 'exits')) if (found.has(l.source)) out.push(l);
    out.sort((a, b) => found.get(a.source).step - found.get(b.source).step);
    const all = cy.collection([...found.keys(), ...over, ...(out.length ? ['internet'] : [])].map(i => cy.getElementById(i)));
    light(all, all.edgesWith(all).filter('.member, .exits'));
    cy.edges('.named').removeClass('named');
    cy.getElementById(id).addClass('chosen');
    for (const [other, { step }] of found) if (step > 1) cy.getElementById(other).addClass('later');
    const at = step => [...found].filter(([, f]) => step(f.step)).map(([other, f]) => [other, f.step > 1 ? `through ${nodes.get(f.by).name}, over ${nodes.get(f.net).name}` : `over ${nodes.get(f.net).name}`]);
    const apart = data.nodes.filter(n => n.kind === 'container' && !found.has(n.id)).map(n => [n.id, null]);
    panel.replaceChildren(put('h2', 'What ' + start.name + ' can reach'),
      put('p', 'A path here means that a connection is possible. Rekey\u2019s own services still ask for a key or token before they answer.', 'soft'));
    list('Directly', at(s => s === 1).sort(byName));
    if (found.size === 1) add(put('p', 'No other container.'));
    list('Outside', out.filter(l => l.source === id).map(l => ['internet', l.text || 'by itself']));
    for (const p of start.proxies) list('Outside, only through', [[p, 'which decides what is allowed']]);
    list('Only by taking over another one first', at(s => s > 1));
    list('Not at all, over a network', apart);
    add(put('p', 'It doesn\u2019t follow what they share in volumes, nor this computer itself.', 'soft'), act('Back to ' + start.name, () => choose(id)), act('Back to everything', everything));
    panel.scrollTop = 0;
    fit(all);
  }

  // ---- The switches.
  for (const [key, text, kinds] of KINDS) {
    if (!data.nodes.some(n => kinds.includes(n.kind))) continue;
    const l = put('label'), i = put('input'); i.type = 'checkbox'; i.checked = true;
    i.addEventListener('change', () => { shown[key] = i.checked; if (chosen && kinds.includes(nodes.get(chosen).kind)) everything(); visible(); fit(); });
    l.append(i, text); document.getElementById('kinds').append(l);
  }
  document.getElementById('made').textContent = data.made;
  document.getElementById('fit').addEventListener('click', () => { everything(); fit(); });
  cy.on('tap', e => { if (e.target === cy) everything(); else if (e.target.isNode()) choose(e.target.id()); });
  addEventListener('keydown', e => { if (e.key === 'Escape') everything(); });
  let moved = false; // once somebody moved the map, it stays where they put it
  document.getElementById('map').addEventListener('pointerdown', () => { moved = true; });
  document.getElementById('map').addEventListener('wheel', () => { moved = true; }, { passive: true });
  new ResizeObserver(() => { cy.resize(); if (!moved && !chosen) cy.fit(cy.elements(':visible'), 24); }).observe(document.getElementById('map'));
  visible(); everything();
})();
