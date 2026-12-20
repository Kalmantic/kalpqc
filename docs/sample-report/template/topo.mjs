// Topology map builder for the KalPQC report template (design reference for the Rust renderer).
// Input: topology.zones (layout col/row/row_span), topology.assets (zone, connections), findings (asset_id).
// Output: inline SVG, "where is what" rows, link rows.
// Routing: forward links run through the gap between column groups on a track chosen to keep labels clear;
// links inside one column (or back to a column on the left) use side channels and a bus in the middle or
// bottom corridor. Each link carries an ID (L01...) shown on its label and in the connections table.
const SEV_ORDER = ["critical", "high", "medium", "low"];
const COL = { critical: "#8f1d2c", high: "#b45309", medium: "#8a6d0b", low: "#3f6212", none: "#1f6b45", external: "#5b6675" };
const esc = s => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const worst = sevs => SEV_ORDER.find(s => sevs.includes(s)) || null;
const hit = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

export function buildTopology(data) {
  const t = data.topology, zones = t.zones, assets = t.assets;
  const A = Object.fromEntries(assets.map(a => [a.id, a]));
  const Z = Object.fromEntries(zones.map(z => [z.id, z]));
  const fById = Object.fromEntries(data.findings.map(f => [f.id, f]));
  for (const a of assets) { a._f = data.findings.filter(f => f.asset_id === a.id); a._worst = worst(a._f.map(f => f.severity)); }
  const links = [];
  for (const a of assets) for (const c of a.connections || []) {
    const sevs = (c.finding_ids || []).map(id => fById[id]?.severity).filter(Boolean);
    links.push({ id: "L" + String(links.length + 1).padStart(2, "0"), from: a.id, to: c.to, protocol_port: c.protocol_port, crypto: c.crypto, finding_ids: c.finding_ids || [], worst: worst(sevs) });
  }

  // geometry
  const W = 1340, TOP = 14, BOTTOM = 30;
  const colX = [0, 330, 792, 1136], colW = [170, 190, 190, 204];
  const rowY = [TOP, TOP + 352], rowH = [342, 344];
  const H = rowY[1] + rowH[1] + BOTTOM;
  const BOTTOM0 = rowY[1] + rowH[1];
  const NW = 170, NH = 58, SIDE = 10;
  const zoneRect = {};
  for (const z of zones) {
    const L = z.layout, span = L.row_span || 1;
    zoneRect[z.id] = { x: colX[L.col], y: rowY[L.row], w: colW[L.col], h: span > 1 ? rowY[1] + rowH[1] - rowY[L.row] : rowH[L.row] };
  }
  const pos = {};
  for (const z of zones) {
    const list = assets.filter(a => a.zone === z.id), r = zoneRect[z.id];
    const top = r.y + 30, bottom = r.y + r.h - 8, slot = (bottom - top) / list.length;
    list.forEach((a, i) => { pos[a.id] = { x: r.x + SIDE + (r.w - 2 * SIDE - NW) / 2, y: top + slot * i + (slot - NH) / 2 }; });
  }
  const cy = id => pos[id].y + NH / 2, cx = id => pos[id].x + NW / 2;
  const colOf = id => Z[A[id].zone].layout.col;
  const obstacles = assets.map(a => ({ x: pos[a.id].x - 3, y: pos[a.id].y - 3, w: NW + 6, h: NH + 6 }));
  for (const z of zones) { const r = zoneRect[z.id]; obstacles.push({ x: r.x + 6, y: r.y + 5, w: z.name.length * 7 + 8, h: 19 }); }
  const labelBoxes = [], segments = [];
  const segRect = s => ({ x: Math.min(s.a[0], s.b[0]) - 1.5, y: Math.min(s.a[1], s.b[1]) - 1.5, w: Math.abs(s.a[0] - s.b[0]) + 3, h: Math.abs(s.a[1] - s.b[1]) + 3 });
  const labelSize = l => { const ids = l.finding_ids.join(" "); const s2 = l.crypto + (ids ? "  " + ids : ""); return { w: Math.max((l.id + "  " + l.protocol_port).length * 4.9, s2.length * 5.1) + 10, h: 25 }; };
  const boxScore = (box, own) => {
    let s = 0;
    for (const o of obstacles) if (hit(box, o)) s += 100;
    for (const b of labelBoxes) if (hit(box, b)) s += 100;
    for (const sg of segments) if (sg.link !== own && hit(box, segRect(sg))) s += 8;
    if (box.x < 0 || box.y < 0 || box.x + box.w > W || box.y + box.h > H) s += 100;
    return s;
  };
  const addSegs = l => { for (let i = 0; i < l.pts.length - 1; i++) segments.push({ a: l.pts[i], b: l.pts[i + 1], link: l.id }); };

  // 1. build routes for every link
  const forward = links.filter(l => colOf(l.to) === colOf(l.from) + 1);
  const groups = {};
  for (const l of forward) (groups[colOf(l.from) + ">" + colOf(l.to)] ||= []).push(l);
  for (const [k, ls] of Object.entries(groups)) {
    const [cf, ct] = k.split(">").map(Number);
    const gL = colX[cf] + colW[cf], gR = colX[ct], gap = gR - gL;
    ls.sort((a, b) => (cy(a.from) - cy(b.from)) || (cy(a.to) - cy(b.to)));
    const n = ls.length;
    ls.forEach((l, i) => { l.tx = gL + gap * (i + 1) / (n + 1); });
    for (const l of ls) { const x1 = pos[l.from].x + NW, x2 = pos[l.to].x; l.pts = [[x1, cy(l.from)], [l.tx, cy(l.from)], [l.tx, cy(l.to)], [x2 - 1, cy(l.to)]]; }
  }
  const other = links.filter(l => colOf(l.to) !== colOf(l.from) + 1);
  const chanCount = {};
  let busBottom = 0;
  const midCorridorY = rowY[0] + rowH[0] + (rowY[1] - rowY[0] - rowH[0]) / 2;
  for (const l of other) {
    const cf = colOf(l.from), ct = colOf(l.to);
    const key = cf + "L"; chanCount[key] = (chanCount[key] || 0) + 1;
    const ch = colX[cf] + SIDE - 3 - (chanCount[key] - 1) * 4;
    if (cf === ct || ct > cf) {
      const down = cy(l.to) > cy(l.from);
      const fromTop = pos[l.from].y < rowY[1];
      let bus;
      if (fromTop) bus = down ? midCorridorY + 2 : midCorridorY - 2;
      else { bus = BOTTOM0 + 9 + busBottom * 8; busBottom++; }
      const yEnd = down ? pos[l.to].y - 1 : pos[l.to].y + NH + 1;
      l.pts = [[pos[l.from].x, cy(l.from)], [ch, cy(l.from)], [ch, bus], [cx(l.to), bus], [cx(l.to), yEnd]];
    } else {
      const yb = BOTTOM0 + 9 + busBottom * 8; busBottom++;
      l.pts = [[pos[l.from].x, cy(l.from)], [ch, cy(l.from)], [ch, yb], [cx(l.to), yb], [cx(l.to), pos[l.to].y + NH + 1]];
    }
  }
  for (const l of links) addSegs(l);

  // 2. labels: candidates sit beside any segment of the link, offset clear of the line.
  // Score: overlapping a node, zone title or another label is forbidden; crossing a line is heavily
  // penalised (own line too, so a label never sits on its own link); ties go to the candidate nearest the link.
  const segDist = (box, s) => {
    const r = segRect(s); const dx = Math.max(r.x - (box.x + box.w), box.x - (r.x + r.w), 0), dy = Math.max(r.y - (box.y + box.h), box.y - (r.y + r.h), 0);
    return Math.hypot(dx, dy);
  };
  const candsFor = l => {
    const sz = labelSize(l), out = [];
    for (let i = 0; i < l.pts.length - 1; i++) {
      const [x1, y1] = l.pts[i], [x2, y2] = l.pts[i + 1];
      const horiz = Math.abs(y1 - y2) < 1, len = horiz ? Math.abs(x2 - x1) : Math.abs(y2 - y1);
      if (len < 6) continue;
      const steps = Math.max(1, Math.round(len / 8));
      for (let k = 0; k <= steps; k++) {
        const t = k / steps, x = x1 + (x2 - x1) * t, y = y1 + (y2 - y1) * t;
        for (const gap of [3, 7, 12, 18, 26, 36]) {
          if (horiz) {
            for (const ax of [-sz.w / 2, -sz.w - 2, 2, -sz.w * 0.25, -sz.w * 0.75]) {
              out.push({ x: x + ax, y: y - sz.h - gap, w: sz.w, h: sz.h });
              out.push({ x: x + ax, y: y + gap, w: sz.w, h: sz.h });
            }
          } else {
            for (const ay of [-sz.h / 2, -sz.h - 2, 2, -sz.h * 0.25, -sz.h * 0.75]) {
              out.push({ x: x + gap, y: y + ay, w: sz.w, h: sz.h });
              out.push({ x: x - sz.w - gap, y: y + ay, w: sz.w, h: sz.h });
            }
          }
        }
      }
    }
    return out;
  };
  const scoreLabel = (box, l) => {
    let s = 0;
    for (const o of obstacles) if (hit(box, o)) s += 1000;
    for (const b of labelBoxes) if (hit(box, b)) s += 1000;
    if (box.x < 0 || box.y < 0 || box.x + box.w > W || box.y + box.h > H) s += 1000;
    let near = Infinity;
    for (const sg of segments) {
      if (hit(box, segRect(sg))) s += 60;
      if (sg.link === l.id) near = Math.min(near, segDist(box, sg));
    }
    // a little breathing room from other lines
    for (const sg of segments) if (!hit(box, segRect(sg)) && segDist(box, sg) < 4) s += 6;
    for (const zr of Object.values(zoneRect)) if (box.y < zr.y + 27 && zr.y + 4 < box.y + box.h && box.x < zr.x + zr.w && zr.x < box.x + box.w) s += 30;
    return s + Math.min(near, 60) * 0.3;
  };
  const order = [...links].sort((a, b) => (b.finding_ids.length - a.finding_ids.length));
  for (const l of order) {
    let best = null, bs = Infinity;
    for (const c of candsFor(l)) { const s = scoreLabel(c, l); if (s < bs - 1e-9) { bs = s; best = c; } }
    l.label = best; l.labelScore = bs; if (best) labelBoxes.push(best);
  }

  // optional per-link label nudges from the findings file (topology.label_offsets: {L07: {dx, dy}})
  for (const l of links) { const o = (t.label_offsets || {})[l.id]; if (o && l.label) { l.label = { ...l.label, x: l.label.x + (o.dx || 0), y: l.label.y + (o.dy || 0) }; } }

  // draw
  let zonesSvg = "", nodes = "", edges = "", labels = "";
  for (const z of zones) {
    const r = zoneRect[z.id];
    zonesSvg += '<rect x="' + r.x + '" y="' + r.y + '" width="' + r.w + '" height="' + r.h + '" rx="4" fill="' + (z.external ? "#f7f8fa" : "#f3f6f9") + '" stroke="#c9d2dc"/>';
    zonesSvg += '<text x="' + (r.x + 10) + '" y="' + (r.y + 19) + '" font-size="14.5" font-weight="600" fill="#0b2545">' + esc(z.name) + '</text>';
  }
  for (const l of links) {
    const c = l.worst ? COL[l.worst] : "#7b8794";
    edges += '<polyline points="' + l.pts.map(p => p.map(v => v.toFixed(1)).join(",")).join(" ") + '" fill="none" stroke="' + c + '" stroke-width="' + (l.worst ? 2 : 1.3) + '" marker-end="url(#arr-' + (l.worst || "none") + ')"/>';
  }
  for (const a of assets) {
    const p = pos[a.id], ext = a.kind === "external", sev = a._worst;
    const stroke = ext ? "#9aa5b1" : sev ? COL[sev] : COL.none;
    nodes += '<g><rect x="' + p.x + '" y="' + p.y + '" width="' + NW + '" height="' + NH + '" rx="3" fill="#ffffff" stroke="' + stroke + '" stroke-width="' + (sev ? 1.8 : 1) + '"' + (ext ? ' stroke-dasharray="4 3"' : '') + '/>';
    if (!ext) nodes += '<rect x="' + (p.x + 0.5) + '" y="' + (p.y + 2) + '" width="4.5" height="' + (NH - 4) + '" fill="' + stroke + '"/>';
    nodes += '<text x="' + (p.x + 12) + '" y="' + (p.y + 18) + '" font-size="14.0" font-weight="600" fill="#0b2545">' + esc(a.map_label) + '</text>';
    const role = a.role.length > 31 ? a.role.slice(0, 30) + "…" : a.role;
    nodes += '<text x="' + (p.x + 12) + '" y="' + (p.y + 33) + '" font-size="11.6" fill="#3d4a5a">' + esc(role) + '</text>';
    if (ext) nodes += '<text x="' + (p.x + 12) + '" y="' + (p.y + 48) + '" font-size="11.3" fill="#5b6675">External network</text>';
    else if (sev) {
      const ids = a._f.map(f => f.id).join(" ");
      const bw = sev.length * 5.6 + 10;
      nodes += '<rect x="' + (p.x + 12) + '" y="' + (p.y + 39) + '" width="' + bw + '" height="14" rx="2" fill="none" stroke="' + COL[sev] + '" stroke-width="0.9"/>';
      nodes += '<text x="' + (p.x + 17) + '" y="' + (p.y + 49.5) + '" font-size="11.0" font-weight="700" fill="' + COL[sev] + '" letter-spacing="0.5">' + sev.toUpperCase() + '</text>';
      nodes += '<text x="' + (p.x + 12 + bw + 6) + '" y="' + (p.y + 49.5) + '" font-size="12.0" font-weight="600" fill="' + COL[sev] + '">' + esc(ids) + '</text>';
    } else nodes += '<text x="' + (p.x + 12) + '" y="' + (p.y + 49.5) + '" font-size="11.3" font-weight="600" fill="' + COL.none + '">No open findings</text>';
    nodes += '</g>';
  }
  for (const l of links) {
    if (!l.label) continue;
    const b = l.label, ids = l.finding_ids.join(" "), c = l.worst ? COL[l.worst] : "#3d4a5a", mx = b.x + b.w / 2;
    labels += '<g><rect x="' + b.x.toFixed(1) + '" y="' + b.y.toFixed(1) + '" width="' + b.w.toFixed(1) + '" height="' + b.h + '" rx="2" fill="#ffffff" fill-opacity="0.95" stroke="#e3e8ee" stroke-width="0.5"/>' +
      '<text x="' + mx.toFixed(1) + '" y="' + (b.y + 10).toFixed(1) + '" text-anchor="middle" font-size="11.0" fill="#3d4a5a"><tspan font-weight="600">' + l.id + '</tspan>  ' + esc(l.protocol_port) + '</text>' +
      '<text x="' + mx.toFixed(1) + '" y="' + (b.y + 21).toFixed(1) + '" text-anchor="middle" font-size="11.3" font-weight="' + (l.worst ? 600 : 400) + '" fill="' + c + '">' + esc(l.crypto) +
      (ids ? ' <tspan font-weight="700">' + esc(ids) + '</tspan>' : '') + '</text></g>';
  }
  const markers = Object.entries(COL).map(([k, c]) => '<marker id="arr-' + k + '" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="' + c + '"/></marker>').join("");
  const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + W + ' ' + H + '" width="100%" font-family="IBM Plex Sans, sans-serif"><defs>' + markers + '</defs>' + zonesSvg + edges + nodes + labels + '</svg>';

  const rows = assets.filter(a => a.kind !== "external").map(a => ({
    id: a.id, name: a.name, zone: Z[a.zone].name, role: a.role, protocol_port: a.protocol_port, crypto_in_use: a.crypto_in_use,
    worst: a._worst, finding_ids: a._f.map(f => f.id).join(", "), contains: (a.contains || []).join(", "),
    connections: (a.connections || []).map(c => A[c.to].map_label).join(", ")
  }));
  const linkRows = links.map(l => ({ ...l, from_label: A[l.from].map_label, to_label: A[l.to].map_label, finding_ids_s: l.finding_ids.join(", ") }));
  const internal = assets.filter(a => a.kind !== "external");
  const kinds = [["tls", "TLS services"], ["ssh", "SSH servers"], ["code", "source-code repositories"], ["keystore", "certificate and key store"]];
  const kindSummary = kinds.map(([k, label]) => ({ label, n: internal.filter(a => a.kind === k).length }));
  const zonesSummary = zones.map(z => {
    const list = assets.filter(a => a.zone === z.id);
    const fs = list.flatMap(a => a._f);
    const inLinks = links.filter(l => l.to && list.some(a => a.id === l.to) || list.some(a => a.id === l.from));
    const lf = [...new Set(inLinks.flatMap(l => l.finding_ids))];
    const all = [...new Set([...fs.map(f => f.id), ...lf])].sort();
    return { name: z.name, external: !!z.external, assets: list.map(a => a.map_label).join(", "), count: list.length,
      worst: worst([...fs.map(f => f.severity), ...inLinks.map(l => l.worst).filter(Boolean)]), finding_ids: all.join(", "), no_findings: all.length === 0,
      links: inLinks.map(l => l.id).join(", ") };
  });
  return { svg, rows, links: linkRows, zones: zonesSummary, kinds: kindSummary, total: internal.length };
}
