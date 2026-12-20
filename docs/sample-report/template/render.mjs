// One-off render helper for the KalPQC report template (box only; not part of any repo).
// Usage: node render.mjs template.html sample-findings.json rendered.html
import fs from "node:fs";
import { buildTopology } from "./topo.mjs";
import { buildPhysicalMap, buildThumbnail, siteId as siteKey } from "./physmap.mjs";
const [tplPath, dataPath, outPath] = process.argv.slice(2);
const data = JSON.parse(fs.readFileSync(dataPath, "utf8"));
const tpl = fs.readFileSync(tplPath, "utf8");

const MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
const esc = s => String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
function get(ctx, path) {
  if (path === ".") return ctx.item;
  if (typeof ctx.item !== "object" || ctx.item === null) { if (ctx.item !== undefined && path !== ".") return ctx.item; }
  let cur;
  if (path.startsWith("root.")) { cur = ctx.root; path = path.slice(5); }
  else if (ctx.item !== undefined && typeof ctx.item === "object" && ctx.item !== null && path.split(".")[0] in ctx.item) cur = ctx.item;
  else if (ctx.item !== undefined && typeof ctx.item !== "object") return ctx.item;
  else cur = ctx.root;
  for (const p of path.split(".")) { if (cur == null) return undefined; cur = cur[p]; }
  return cur;
}
const filters = {
  date: v => { const [y,m,d] = String(v).slice(0,10).split("-").map(Number); return d + " " + MONTHS[m-1] + " " + y; },
  datetime: v => { const s = String(v); return filters.date(s) + ", " + s.slice(11,16) + " IST"; },
  short: v => String(v).slice(0,16) + "…",
  join: v => (v || []).join(", "),
  plural: (v, w) => v === 1 ? w : w + "s",
  delta: (prev, cur) => { const d = cur - prev; return d === 0 ? "no change (was " + prev + ")" : (d < 0 ? "▼ " : "▲ ") + Math.abs(d) + (d < 0 ? " fewer" : " more") + " (was " + prev + ")"; },
  deltaShort: (prev, cur) => { const d = cur - prev; return d === 0 ? "0" : (d > 0 ? "+" : "−") + Math.abs(d); },
  posture: v => ({ action_required: "Verdict: action required", attention: "Verdict: needs attention", good: "Verdict: no critical weaknesses found" }[v] || v),
  statusLabel: v => ({ binding: "Binding", advisory: "Advisory", planning: "NIST schedule", binding_ca: "Binding on CAs" }[v] || v),
  barh: v => Math.round((v / filters.maxOpen) * 100) + "%",
  wbr: v => esc(v).replace(/([.:\/_-])/g, "$1<wbr>"),
  raw: v => v,
  cites: v => (v || []).map(c => esc(c.source) + ", " + esc(c.clause) + " (" + esc(filters.statusLabel(c.status).toLowerCase()) + ")").join("; ") + ".",
};

// Derived fields the renderer computes from the signed JSON (documented in FIELDS.md).
filters.maxOpen = Math.max(...data.history.trend.map(t => t.open_findings), 1);
for (const t of data.history.trend) t.open_minus_critical = t.open_findings - t.critical;
const order = ["critical","high","medium","low"];
const labels = { critical: "Fix now", high: "Fix soon", medium: "Plan a fix", low: "Housekeeping" };
data.findings_by_severity = order.map(s => ({ severity: s, label: labels[s], items: data.findings.filter(f => f.severity === s).map(f => ({ ...f, is_new: f.change === "new", no_citations: !(f.citations || []).length })) })).filter(g => g.items.length);
data.history.rows = order.map(s => { const b = data.history.previous_run.failed_by_severity[s], a = data.history.current_failed_by_severity[s]; const d = a - b; return { severity: s, before: b, after: a, change: d === 0 ? "0" : (d > 0 ? "+" : "−") + Math.abs(d), cls: d < 0 ? "better" : d > 0 ? "worse" : "" }; });
{ const r = data.history.resolved.length, n = data.history.new.length; data.history.change_headline = r + " finding" + (r===1?"":"s") + " fixed, " + n + " new since the previous scan"; }

function findClose(html, start, tag) {
  const re = new RegExp("<(/?)" + tag + "\\b[^>]*>", "g"); re.lastIndex = start; let depth = 1, m;
  while ((m = re.exec(html))) { depth += m[1] ? -1 : 1; if (depth === 0) return { innerEnd: m.index, end: re.lastIndex }; }
  throw new Error("unclosed " + tag);
}
function processBlocks(html, ctx) {
  const re = /<(\w+)([^>]*?)\sdata-(each|if)="([^"]+)"([^>]*)>/;
  let out = "", rest = html;
  while (true) {
    const m = re.exec(rest); if (!m) { out += rest; break; }
    const [full, tag, , kind, path] = m;
    const openEnd = m.index + full.length;
    out += rest.slice(0, m.index);
    let inner, after;
    const selfClosing = /\/>$/.test(full);
    if (selfClosing) { inner = ""; after = openEnd; }
    else { const c = findClose(rest, openEnd, tag); inner = rest.slice(openEnd, c.innerEnd); after = c.end; }
    const cleanOpen = full.replace(/\sdata-(each|if)="[^"]+"/, "");
    const closeTag = selfClosing ? "" : "</" + tag + ">";
    if (kind === "each") {
      const arr = get(ctx, path) || [];
      for (const it of arr) { const c2 = { root: ctx.root, item: it }; out += cleanOpen + render(processBlocks(inner, c2), c2) + closeTag; }
    } else if (get(ctx, path)) {
      out += cleanOpen + render(processBlocks(inner, ctx), ctx) + closeTag;
    }
    rest = rest.slice(after);
  }
  return out;
}
function render(html, ctx) {
  return html.replace(/\{\{\s*([^}]+?)\s*\}\}/g, (_, expr) => {
    const parts = expr.split("|").map(s => s.trim());
    let v = get(ctx, parts[0]);
    let raw = false;
    for (const f of parts.slice(1)) {
      const fm = f.match(/^(\w+)(?:\s+(.+))?$/);
      if (fm[1] === "delta" || fm[1] === "deltaShort") v = filters[fm[1]](v, get(ctx, fm[2].trim()));
      else if (fm[2]) v = filters[fm[1]](v, fm[2].replace(/["']/g, ""));
      else v = filters[fm[1]](v);
      if (fm[1] === "cites" || fm[1] === "wbr" || fm[1] === "raw") raw = true;
    }
    return raw ? v : esc(v);
  });
}
// Topology (schema 1.1): map SVG, "where is what" rows, and finding back-links.
if (data.topology) {
  const topo = buildTopology(data);
  data.topology.svg = topo.svg;
  data.topology.rows = topo.rows.map(r => ({ ...r, no_findings: !r.worst, zone_name: r.zone }));
  data.topology.links = topo.links;
  data.topology.zone_rows = topo.zones;
  data.topology.kind_summary = topo.kinds;
  data.topology.asset_total = topo.total;
  const zoneName = Object.fromEntries(data.topology.zones.map(z => [z.id, z.name]));
  const siteById = Object.fromEntries((data.sites || []).map(s => [s.id, s]));
  const BOARD_ZONE = { dmz: "Internet edge", partner: "Payment zone", app: "Core banking zone", core: "Core banking zone", mgmt: "Admin zone" };
  if (data.sites) { const phy = buildPhysicalMap(data); data.physical_map = { ...data.physical_map, svg: phy.svg, thumb: buildThumbnail(data), inset: phy.inset, site_rows: phy.siteRows, primary_name: phy.primary.short_name }; }
  const assetById = Object.fromEntries(data.topology.assets.map(a => [a.id, a]));
  if (data.sites) {
    const byName = Object.fromEntries(data.topology.assets.map(a => [a.name, a]));
    data.topology.rows = data.topology.rows.map(row => {
      const a = byName[row.name]; const s = a && a.site && typeof a.site === "object" ? a.site : null;
      const site = s ? siteById[s.id] : null;
      return { ...row, site_name: site ? site.short_name : "", location_source: s ? (s.location_source_type === "confirmed" ? "Confirmed" : "Inferred") + ": " + s.location_source : "", confidence: s ? s.confidence : "" };
    });
  }
  for (const g of data.findings_by_severity) for (const f of g.items) {
    const a = assetById[f.asset_id];
    if (a && siteById[siteKey(a)]) {
      const s = siteById[siteKey(a)];
      const z = s.zones ? (BOARD_ZONE[a.zone] || zoneName[a.zone]) : null;
      f.location = s.short_name + (z ? " · " + z : "") + ((a.contains || []).includes(f.asset.name) ? " (held in the core-banking key store)" : "");
      f.logical_location = zoneName[a.zone] + " · " + a.role;
    } else if (a) f.location = zoneName[a.zone] + " · " + a.role;
  }
}

// Readability pass: owners and targets per finding, plain "what's wrong", compliance mapping rows.
const OWNER = {
  "F-01": ["Digital Payments (sample)", "Within 30 days"],
  "F-02": ["Core Banking IT (sample)", "Within 30 days"],
  "F-03": ["Digital Channels (sample)", "Within 7 days"],
  "F-04": ["Infrastructure Security (sample)", "Within 60 days"],
  "F-05": ["Infrastructure Security (sample)", "Plan by Q2 2027"],
  "F-06": ["Partner Integrations (sample)", "Within 60 days"],
  "F-07": ["Core Banking IT (sample)", "Within 90 days"],
  "F-08": ["Treasury Operations (sample)", "At next renewal, before 1 Jan 2027"],
  "F-09": ["Mobile Banking (sample)", "Within 90 days"],
  "F-10": ["Infrastructure Security (sample)", "Within 90 days"],
  "F-11": ["Infrastructure Security (sample)", "With the next OpenSSH upgrade"],
};
const STATUS = { binding: "Binding", advisory: "Advisory", planning: "NIST schedule", binding_ca: "Binding on CAs" };
for (const g of data.findings_by_severity) for (const f of g.items) {
  const o = OWNER[f.id] || ["To be assigned", "To be set"];
  f.owner = f.owner || o[0]; f.target = f.target || o[1];
}
data.compliance_rows = data.findings.map(f => {
  const cs = f.citations || [];
  return { id: f.id, severity: f.severity, title: f.title, rules: cs.map(c => c.source + ", " + c.clause), statuses: cs.map(c => STATUS[c.status] || c.status), none: !cs.length,
    binding: cs.some(c => c.status === "binding" || c.status === "binding_ca") };
});
data.compliance_binding_count = data.compliance_rows.filter(r => r.binding).length;

// Split findings into fixed pages so every page opens with its own takeaway headline.
{ const G = data.findings_by_severity; const by = s => G.filter(g => g.severity === s);
  const hi = by("high")[0]; const me = by("medium")[0];
  data.findings_pages = {
    a: by("critical"),
    b: hi ? [{ ...hi, items: hi.items.slice(0, 2) }] : [],
    c: [...(hi ? [{ ...hi, items: hi.items.slice(2), label: "Fix soon (continued)" }] : []), ...(me ? [{ ...me, items: me.items.slice(0, 1) }] : [])],
    d: [...(me ? [{ ...me, items: me.items.slice(1), label: "Plan a fix (continued)" }] : []), ...by("low")],
  };
}
const root = { root: data, item: undefined };
const html = render(processBlocks(tpl, root), root);
fs.writeFileSync(outPath, html);
console.log("wrote", outPath, html.length);
