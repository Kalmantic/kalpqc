// Board-level physical map (schema 1.2): outline of India with the bank's sites, drawn as inline SVG.
// Input: sites[], topology.assets[].site {id, location_source, confidence}, findings[].asset_id, physical_map{}.
// Outline: india-outline.json (simplified from the DataMeet India composite boundary, used only as geometry).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SEV = ["critical", "high", "medium", "low"];
const COL = { critical: "#8f1d2c", high: "#b45309", medium: "#8a6d0b", low: "#3f6212", ok: "#1f6b45", unscanned: "#8a94a0" };
const NAVY = "#0b2545", NAVY2 = "#163a63", INK = "#1b2430", MUTED = "#5b6675";
const FONT = "IBM Plex Sans, Source Sans 3, sans-serif";
const esc = s => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const worst = sevs => SEV.find(s => sevs.includes(s)) || null;
const sevCol = s => COL[s === "critical" ? "critical" : s === "low" ? "low" : s ? "high" : "ok"];
// marker colour: red = critical present; amber = other findings; green = scanned, nothing open; grey = not scanned
const markerColour = (site, fs) => !site.scanned ? "unscanned" : !fs.length ? "ok" : fs.some(f => f.severity === "critical") ? "critical" : "high";
export const siteId = a => (a && a.site && typeof a.site === "object") ? a.site.id : (a ? a.site : null);

export function buildPhysicalMap(data) {
  const pm = data.physical_map, sites = data.sites;
  const assets = data.topology.assets;
  const fById = Object.fromEntries(data.findings.map(f => [f.id, f]));
  const assetById = Object.fromEntries(assets.map(a => [a.id, a]));
  const siteOf = Object.fromEntries(sites.map(s => [s.id, s]));
  const assetsAt = sid => assets.filter(a => siteId(a) === sid);
  const findingsAt = sid => data.findings.filter(f => siteId(assetById[f.asset_id]) === sid);
  const counts = fs => SEV.map(s => ({ sev: s, n: fs.filter(f => f.severity === s).length })).filter(c => c.n);
  const countText = fs => fs.length ? counts(fs).map(c => c.n + " " + c.sev).join(" · ") : "";
  // location basis per site: confirmed if every asset there is confirmed; otherwise inferred
  const basis = sid => {
    const as = assetsAt(sid).map(a => a.site).filter(s => s && typeof s === "object");
    if (!as.length) { const s = siteOf[sid]; return { confirmed: s.location_source_type !== "inferred", sources: s.location_source ? [s.location_source] : [], confidence: s.confidence || "" }; }
    const confirmed = as.some(s => s.location_source_type === "confirmed");
    const sources = [...new Set(as.filter(s => !confirmed || s.location_source_type === "confirmed").map(s => s.location_source))];
    const rank = { high: 3, medium: 2, low: 1 };
    const confidence = as.filter(s => !confirmed || s.location_source_type === "confirmed").map(s => s.confidence).sort((a, b) => (rank[a] || 0) - (rank[b] || 0))[0];
    return { confirmed, sources, confidence, nConfirmed: as.filter(s => s.location_source_type === "confirmed").length, n: as.length };
  };

  const W = 1230, H = 560;
  const rings = JSON.parse(fs.readFileSync(path.join(HERE, "india-outline.json"), "utf8"));
  const k = Math.cos(22 * Math.PI / 180), S = 16.6, OX = 286, OY = 6;
  const P = (lon, lat) => [OX + (lon - 66) * k * S, OY + (38 - lat) * S];
  const outline = rings.map(r => "M" + r.map(([lon, lat]) => P(lon, lat).map(v => v.toFixed(1)).join(",")).join("L") + "Z").join(" ");

  const text = (x, y, s, o = {}) => '<text x="' + x.toFixed(1) + '" y="' + y.toFixed(1) + '" font-family="' + FONT + '" font-size="' + (o.size || 13) + '" font-weight="' + (o.weight || 400) + '" fill="' + (o.fill || INK) + '" text-anchor="' + (o.anchor || "start") + '">' + esc(s) + '</text>';

  let land = '<path d="' + outline + '" fill="#eef2f6" stroke="#9fb0c3" stroke-width="1.3" stroke-linejoin="round"/>';
  let under = "", over = "";

  const pos = {};
  for (const s of sites) pos[s.id] = P(s.lon, s.lat);
  const mum = pos[pm.primary_site];
  const cloud = sites.find(s => s.type === "cloud_region");
  if (cloud) pos[cloud.id] = [mum[0] - 112, mum[1] - 62];

  const info = {};
  for (const s of sites) { const fs = findingsAt(s.id); info[s.id] = { fs, colour: markerColour(s, fs), counts: countText(fs), basis: basis(s.id) }; }

  // external connection badges in the sea off the south-west coast
  const extAssets = assets.filter(a => a.kind === "external" && a.id !== "internet");
  const extBadges = extAssets.map(e => {
    const targets = (e.connections || []).map(c => assetById[c.to]).filter(Boolean);
    const fs = data.findings.filter(f => (e.connections || []).some(c => (c.finding_ids || []).includes(f.id)));
    return { id: e.id, label: e.map_label || e.name, fs, worst: worst(fs.map(f => f.severity)), site: siteId(targets[0]) };
  });
  const bx = 30, bw = 128, bh = 42;
  extBadges.forEach((b, i) => { b.box = { x: bx, y: 462 + i * 48 }; });

  // callouts, grouped by site, ordered north to south by site
  const callouts = pm.callouts.map(c => {
    const f = fById[c.finding_id], a = assetById[f.asset_id], s = siteOf[siteId(a)];
    return { ...c, f, a, s, sev: f.severity };
  });
  const cx0 = 770, cw = 454, ch = 72, gap = 8, groupGap = 8;
  const total = callouts.length * ch + (callouts.length - 1) * gap;
  let cy = Math.max(4, (H - total) / 2);
  callouts.forEach(c => { c.box = { x: cx0, y: cy, w: cw, h: ch }; cy += ch + gap; });

  // leader lines: one per site, from the site marker to a bracket spanning that site's callouts
  const groups = {};
  for (const c of callouts) (groups[c.s.id] ||= []).push(c);
  const bracketX = cx0 - 16;
  for (const [sid, cs] of Object.entries(groups)) {
    const [sx, sy] = pos[sid];
    const top = cs[0].box.y + 10, bot = cs[cs.length - 1].box.y + cs[cs.length - 1].box.h - 10;
    const mid = (top + bot) / 2;
    const col = COL[info[sid].colour] === COL.unscanned ? MUTED : COL[info[sid].colour];
    const ex = sx + (siteOf[sid].type === "cloud_region" ? 24 : 14) * (sx > bracketX ? -1 : 1);
    under += '<path d="M' + ex.toFixed(1) + ',' + sy.toFixed(1) + ' L' + bracketX + ',' + mid.toFixed(1) + '" fill="none" stroke="' + col + '" stroke-width="1" opacity="0.7"/>';
    if (cs.length > 1) under += '<path d="M' + bracketX + ',' + top + ' L' + bracketX + ',' + bot + '" stroke="' + col + '" stroke-width="1" opacity="0.7"/>';
    for (const c of cs) { const y1 = c.box.y + c.box.h / 2; under += '<path d="M' + bracketX + ',' + y1 + ' L' + cx0 + ',' + y1 + '" stroke="' + col + '" stroke-width="1" opacity="0.7"/>'; }
  }

  // external badge lines to primary DC
  for (const b of extBadges) {
    const t = pos[b.site] || mum;
    under += '<path d="M' + (b.box.x + bw) + ',' + (b.box.y + bh / 2) + ' L' + (t[0] - 12) + ',' + (t[1] + 8) + '" stroke="#9fb0c3" stroke-width="1.1" stroke-dasharray="2 3" fill="none"/>';
  }
  if (cloud) under += '<path d="M' + (pos[cloud.id][0] + 18) + ',' + (pos[cloud.id][1] + 8) + ' L' + (mum[0] - 8) + ',' + (mum[1] - 6) + '" stroke="#9fb0c3" stroke-width="1.1" stroke-dasharray="2 3"/>';

  // markers: solid = confirmed location, hollow with dashed ring = inferred location
  const marker = (x, y, colour, big, confirmed) => {
    const r = big ? 10.5 : 8;
    let s = '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + (r + 3.5) + '" fill="#ffffff" opacity="0.92"/>';
    const c = COL[colour];
    if (colour === "unscanned") s += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + r + '" fill="#ffffff" stroke="' + COL.unscanned + '" stroke-width="2.2"/>';
    else if (confirmed) s += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + r + '" fill="' + c + '" stroke="#ffffff" stroke-width="1.8"/>';
    else s += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + r + '" fill="#ffffff" stroke="' + c + '" stroke-width="3"/>';
    if (!confirmed && colour !== "unscanned") s += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + (r + 3.2) + '" fill="none" stroke="' + c + '" stroke-width="1.2" stroke-dasharray="2.5 2"/>';
    return s;
  };
  if (cloud) {
    const [x, y] = pos[cloud.id], inf = info[cloud.id], c = COL[inf.colour];
    const glyph = 'M10,26 a9,9 0 0 1 1,-17.8 a12,12 0 0 1 22.6,-2.4 a8.5,8.5 0 0 1 1.4,20.2 Z';
    over += '<g transform="translate(' + (x - 22).toFixed(1) + ',' + (y - 14).toFixed(1) + ')">';
    over += inf.basis.confirmed ? '<path d="' + glyph + '" fill="' + c + '" stroke="#ffffff" stroke-width="2"/>' : '<path d="' + glyph + '" fill="#ffffff" stroke="' + c + '" stroke-width="2.6"/>';
    if (!inf.basis.confirmed) over += '<path d="' + glyph + '" fill="none" stroke="' + c + '" stroke-width="1.1" stroke-dasharray="2.5 2" transform="translate(-3,-3) scale(1.14)"/>';
    over += '</g>';
  }
  for (const s of sites) {
    if (s.type === "cloud_region") continue;
    const [x, y] = pos[s.id];
    over += marker(x, y, info[s.id].colour, s.id === pm.primary_site, info[s.id].basis.confirmed);
  }

  const halos = [];
  // site labels: hand-tuned anchors
  const labelCfg = {
    "del-hq": { dx: 0, dy: -72, anchor: "middle" },
    "mum-dc": { dx: -18, dy: 26, anchor: "end" },
    "cloud-mum": { dx: -4, dy: -50, anchor: "middle" },
    "hyd-branch": { dx: 16, dy: -34, anchor: "start" },
    "blr-dr": { dx: 0, dy: 30, anchor: "middle" },
  };
  over += text(bx, 450, "External networks, linked to Mumbai DC", { size: 17.5, weight: 600, fill: MUTED });
  for (const b of extBadges) {
    const c = b.worst ? COL[b.worst] : "#9aa5b1";
    over += '<rect x="' + b.box.x + '" y="' + b.box.y + '" width="' + bw + '" height="' + bh + '" rx="4" fill="#ffffff" stroke="' + c + '" stroke-width="1.3" stroke-dasharray="4 3"/>';
    over += text(b.box.x + bw / 2, b.box.y + 19, b.label, { size: 17.5, weight: 600, fill: NAVY2, anchor: "middle" });
    const t = b.fs.length ? b.worst[0].toUpperCase() + b.worst.slice(1) + " · " + [...new Set(b.fs.map(f => f.id))].join(" ") : "No findings on link";
    over += text(b.box.x + bw / 2, b.box.y + 35, t, { size: 17, fill: b.worst ? COL[b.worst] : MUTED, anchor: "middle" });
  }

  let labels = "";
  for (const s of sites) {
    const [x, y] = pos[s.id], c = labelCfg[s.id] || { dx: 14, dy: 0, anchor: "start" };
    const lx = x + c.dx, ly = y + c.dy, inf = info[s.id];
    labels += text(lx, ly, s.short_name, { size: 19.5, weight: 600, fill: NAVY, anchor: c.anchor });
    let yy = ly + 18;
    if (s.type !== "cloud_region") { labels += text(lx, yy, s.city, { size: 17.5, fill: MUTED, anchor: c.anchor }); yy += 18; }
    const line2 = inf.fs.length ? inf.counts : s.scanned ? "No open findings" : "Not in this scan's scope";
    const col2 = inf.fs.length ? COL[inf.colour] : s.scanned ? COL.ok : MUTED;
    labels += text(lx, yy, line2, { size: 17.5, weight: inf.fs.length ? 600 : 400, fill: col2, anchor: c.anchor });
    yy += 18;
    const b = inf.basis;
    const src = (b.confirmed ? "Confirmed location" : "Inferred location") + (b.confidence ? " · " + b.confidence : "");
    labels += text(lx, yy, src, { size: 17.5, fill: MUTED, anchor: c.anchor });
  }
  const haloLabels = labels.replaceAll("<text ", '<text style="paint-order:stroke" stroke="#ffffff" stroke-width="7" stroke-linejoin="round" ');
  for (const h of halos) over += h.replace("<text ", '<text style="paint-order:stroke" stroke="#ffffff" stroke-width="7" stroke-linejoin="round" ');
  for (const c of callouts) {
    const b = c.box, col = sevCol(c.sev);
    over += '<rect x="' + b.x + '" y="' + b.y + '" width="' + b.w + '" height="' + b.h + '" rx="4" fill="#ffffff" stroke="#d5dbe3" stroke-width="1"/>';
    over += '<rect x="' + b.x + '" y="' + b.y + '" width="4" height="' + b.h + '" fill="' + col + '"/>';
    over += text(b.x + 14, b.y + 23, c.s.short_name + " · " + c.system, { size: 18.5, weight: 600, fill: NAVY });
    over += text(b.x + 14, b.y + 44, c.text, { size: 17, weight: 600, fill: col });
    const loc = c.a.site && typeof c.a.site === "object" ? "Location " + (c.a.site.location_source_type === "confirmed" ? "confirmed" : "inferred") + ": " + c.a.site.location_source : "";
    over += text(b.x + 14, b.y + 64, c.f.id + "   ·   " + loc, { size: 17, fill: MUTED });
  }

  const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Physical map of the bank\'s sites in India with weak cryptography marked">' + land + under + over + haloLabels + labels + "</svg>";

  const ps = siteOf[pm.primary_site];
  const inset = (ps.zones || []).map(z => {
    const za = assets.filter(a => siteId(a) === ps.id && z.topology_zones.includes(a.zone));
    const fs = data.findings.filter(f => za.some(a => a.id === f.asset_id));
    return { name: z.name, assets: za.length, colour: fs.some(f => f.severity === "critical") ? "critical" : fs.length ? "high" : "ok", counts: countText(fs) || "No open findings", ids: fs.map(f => f.id).join(" ") };
  });
  const siteRows = sites.map(s => { const b = info[s.id].basis; return { ...s, colour: info[s.id].colour, counts: info[s.id].counts, assets: assetsAt(s.id).length, basis: b, basis_label: (b.confirmed ? "Confirmed: " : "Inferred: ") + b.sources.join(", ") }; });
  return { svg, inset, siteRows, primary: ps };
}

// Small thumbnail for the board brief: outline, site markers and the critical weaknesses only.
export function buildThumbnail(data) {
  const sites = data.sites, pm = data.physical_map;
  const assets = data.topology.assets;
  const assetById = Object.fromEntries(assets.map(a => [a.id, a]));
  const rings = JSON.parse(fs.readFileSync(path.join(HERE, "india-outline.json"), "utf8"));
  const k = Math.cos(22 * Math.PI / 180), S = 16.6, OX = 286, OY = 6;
  const P = (lon, lat) => [OX + (lon - 66) * k * S, OY + (38 - lat) * S];
  const outline = rings.map(r => "M" + r.map(([lon, lat]) => P(lon, lat).map(v => v.toFixed(1)).join(",")).join("L") + "Z").join(" ");
  const pos = {};
  for (const s of sites) pos[s.id] = P(s.lon, s.lat);
  const mum = pos[pm.primary_site];
  const cloud = sites.find(s => s.type === "cloud_region");
  if (cloud) pos[cloud.id] = [mum[0] - 112, mum[1] - 62];
  let g = '<path d="' + outline + '" fill="#eef2f6" stroke="#9fb0c3" stroke-width="2" stroke-linejoin="round"/>';
  if (cloud) g += '<path d="M' + (pos[cloud.id][0] + 20) + ',' + (pos[cloud.id][1] + 10) + ' L' + (mum[0] - 10) + ',' + (mum[1] - 7) + '" stroke="#9fb0c3" stroke-width="2" stroke-dasharray="4 5"/>';
  for (const s of sites) {
    const [x, y] = pos[s.id];
    const fs = data.findings.filter(f => siteId(assetById[f.asset_id]) === s.id);
    const colour = markerColour(s, fs);
    const as = assets.filter(a => siteId(a) === s.id).map(a => a.site).filter(a => a && typeof a === "object");
    const confirmed = as.length ? as.some(a => a.location_source_type === "confirmed") : s.location_source_type !== "inferred";
    const r = s.id === pm.primary_site ? 15 : 11;
    const c = COL[colour];
    if (s.type === "cloud_region") {
      g += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + r + '" fill="#ffffff" stroke="' + c + '" stroke-width="4"/>';
    } else if (colour === "unscanned") g += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + r + '" fill="#ffffff" stroke="' + COL.unscanned + '" stroke-width="3"/>';
    else if (confirmed) g += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + r + '" fill="' + c + '" stroke="#ffffff" stroke-width="2.5"/>';
    else g += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + r + '" fill="#ffffff" stroke="' + c + '" stroke-width="4.5"/>';
    if (!confirmed && colour !== "unscanned") g += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + (r + 5) + '" fill="none" stroke="' + c + '" stroke-width="2" stroke-dasharray="4 3"/>';
  }
  const T = (x, y, s, o = {}) => '<text x="' + x + '" y="' + y + '" font-family="' + FONT + '" font-size="' + (o.size || 24) + '" font-weight="' + (o.weight || 400) + '" fill="' + (o.fill || NAVY) + '" text-anchor="' + (o.anchor || "start") + '" style="paint-order:stroke" stroke="#ffffff" stroke-width="5" stroke-linejoin="round">' + esc(s) + '</text>';
  g += T(mum[0] - 24, mum[1] + 8, "Mumbai Primary DC", { weight: 600, anchor: "end" });
  g += T(mum[0] - 24, mum[1] + 36, "2 critical weaknesses", { size: 22, weight: 600, fill: COL.critical, anchor: "end" });
  // crop to the landmass and markers
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="270 0 440 600" role="img" aria-label="Small map of India showing the bank sites; the two critical weaknesses are in the Mumbai Primary Data Centre">' + g + "</svg>";
}
