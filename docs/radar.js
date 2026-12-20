import { build } from "./queries.js";
import { hunts } from "./hunts.js";
import { setupDesk, loadFeed, attach, researchPin } from "./desk.js";
const $ = (id) => document.getElementById(id);
const fmt = (n) => n.toLocaleString("en-US");
const hour = 3600000,
  size = 25;
const filters = ["type", "family", "threat", "confidence", "age"];
const titles = {
  domain: "Domain",
  "ip:port": "IP:port",
  url: "URL",
  sha256_hash: "SHA256",
  md5_hash: "MD5",
  sha1_hash: "SHA1",
};
let snapshot,
  rows,
  matches,
  selected,
  page = 0,
  asOf;
function el(tag, value, cls) {
  const node = document.createElement(tag);
  if (value != null) node.textContent = value;
  if (cls) node.className = cls;
  return node;
}
function utc(ms) {
  return Number.isFinite(ms)
    ? new Date(ms).toISOString().slice(0, 16).replace("T", " ")
    : "Unknown";
}
function defang(value) {
  return value.replace(/^http/i, "hxxp").replaceAll(".", "[.]");
}
function choices(id, label, values) {
  $(id).replaceChildren(new Option(label, ""));
  for (const v of [...new Set(values.filter(Boolean))].sort()) {
    $(id).add(
      new Option(id === "type" ? titles[v] || v : v.replaceAll("_", " "), v),
    );
  }
}
function ageCheck() {
  const age = Date.now() - asOf;
  const stale = age > 3 * hour || age < -300000;
  $("status").classList.toggle("stale", stale);
  $("status").textContent =
    (stale ? "Check freshness · " : "Snapshot · ") + utc(asOf) + " UTC";
}
function init(data) {
  snapshot = data;
  asOf = Date.parse(data.generated_at);
  if (!Number.isFinite(asOf) || !data.indicators.length)
    throw Error("Invalid snapshot");
  rows = data.indicators
    .map((i) => ({
      ...i,
      seen: Date.parse(i.first_seen.replace(" ", "T") + "Z"),
      terms: [
        i.ioc_value,
        i.ioc_id,
        i.malware,
        i.malware_alias,
        i.tags,
        i.reporter,
        i.threat_type,
      ]
        .join(" ")
        .toLowerCase(),
    }))
    .sort((a, b) => (b.seen || 0) - (a.seen || 0));
  choices(
    "type",
    "All types",
    rows.map((i) => i.ioc_type),
  );
  choices(
    "family",
    "All families",
    rows.map((i) => i.malware),
  );
  choices(
    "threat",
    "All threats",
    rows.map((i) => i.threat_type),
  );
  choices(
    "source",
    "All sources",
    data.research.map((a) => a.source),
  );
  const recent = rows.filter(
    (i) => i.seen >= asOf - 24 * hour && i.seen <= asOf,
  );
  for (const [label, n] of [
    ["Indicators", rows.length],
    ["First seen · 24h", recent.length],
    ["Confidence ≥90%", rows.filter((i) => i.confidence >= 90).length],
    ["Research reports", data.research.length],
  ]) {
    const card = el("div", null, "metric");
    card.append(el("label", label), el("strong", fmt(n)));
    $("metrics").append(card);
  }
  if (data.feed_errors?.length) {
    $("warning").hidden = false;
    $("warning").textContent =
      "Incomplete research coverage · " + data.feed_errors.join(" · ");
  }
  loadFeed(data, inspect);
  ageCheck();
  setInterval(ageCheck, 60000);
  filterRows();
  $("workspace").hidden = $("hunt").getAttribute("aria-pressed") !== "true";
  if (!$("reports").hidden) reports();
}
function filterRows() {
  const q = $("search")
    .value.trim()
    .toLowerCase()
    .replaceAll("[.]", ".")
    .replace(/^hxxp/, "http");
  const [type, family, threat, score, age] = filters.map((id) => $(id).value);
  matches = rows.filter(
    (i) =>
      (!q || i.terms.includes(q)) &&
      (!type || type === i.ioc_type) &&
      (!family || family === i.malware) &&
      (!threat || threat === i.threat_type) &&
      i.confidence >= Number(score) &&
      (!+age || (i.seen >= asOf - age * hour && i.seen <= asOf)),
  );
  if ($("order").value === "score")
    matches.sort((a, b) => b.confidence - a.confidence);
  page = 0;
  renderPage();
  charts();
}
function charts() {
  const counts = new Map(),
    bins = Array(24).fill(0);
  const start = asOf - 24 * hour;
  for (const i of matches) {
    counts.set(i.malware, (counts.get(i.malware) || 0) + 1);
    if (i.seen >= start && i.seen <= asOf)
      bins[Math.min(23, Math.floor((i.seen - start) / hour))]++;
  }
  $("chart").replaceChildren();
  const max = Math.max(1, ...bins);
  bins.forEach((v, j) => {
    const b = el("div", null, "bar");
    b.tabIndex = 0;
    b.setAttribute("role", "img");
    b.setAttribute(
      "aria-label",
      utc(start + j * hour).slice(11) + " · " + fmt(v) + " records",
    );
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 10 100");
    svg.setAttribute("preserveAspectRatio", "none");
    const rect = document.createElementNS(svg.namespaceURI, "rect");
    const h = v ? Math.max(2, (100 * v) / max) : 0;
    for (const [k, val] of Object.entries({
      y: 100 - h,
      width: 10,
      height: h,
      fill: "currentColor",
      rx: 1,
    }))
      rect.setAttribute(k, val);
    svg.append(rect);
    b.append(svg);
    $("chart").append(b);
  });
  $("axis").replaceChildren(
    ...[0, 6, 12, 18, 24].map((j) =>
      el("span", utc(start + j * hour).slice(11)),
    ),
  );
  $("families").replaceChildren();
  const top = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 5);
  for (const [name, n] of top) {
    const b = el("button", null, "family"),
      p = el("progress");
    p.max = top[0][1];
    p.value = n;
    b.title = "Filter by " + name;
    b.append(el("span", name), p, el("b", fmt(n)));
    b.onclick = () => {
      $("family").value = $("family").value === name ? "" : name;
      filterRows();
    };
    $("families").append(b);
  }
  if (!top.length) $("families").textContent = "No matching records";
}
function renderPage() {
  const total = matches.length;
  $("count").textContent = fmt(total);
  $("empty").hidden = !!total;
  $("download").disabled = !total;
  $("prev").disabled = !page;
  $("next").disabled = (page + 1) * size >= total;
  $("page").textContent = total
    ? fmt(page * size + 1) +
      "–" +
      fmt(Math.min(total, (page + 1) * size)) +
      " of " +
      fmt(total)
    : "0 results";
  $("results").replaceChildren();
  for (const i of matches.slice(page * size, (page + 1) * size)) {
    const row = el("tr"),
      button = el("button", defang(i.ioc_value), "link");
    button.onclick = () => inspect(i);
    row.onclick = (e) => {
      if (e.target !== button) button.click();
    };
    for (const child of [
      button,
      el("span", titles[i.ioc_type] || i.ioc_type, "badge"),
      el("span", i.malware),
      el("span", i.threat_type.replaceAll("_", " ")),
      el("span", i.confidence + "%", i.confidence >= 90 ? "high" : ""),
      el("span", utc(i.seen)),
    ]) {
      const td = el("td");
      td.append(child);
      row.append(td);
    }
    $("results").append(row);
  }
}
function inspect(i) {
  selected = i;
  $("detailLabel").textContent = "INDICATOR DETAILS";
  $("pivot").hidden = false;
  $("selected").textContent = defang(i.ioc_value);
  $("facts").replaceChildren();
  for (const [k, v] of Object.entries({
    Malware: i.malware,
    Threat: i.threat_type,
    "First seen · UTC": i.first_seen,
    "Last seen · UTC": i.last_seen,
    Confidence: i.confidence + "%",
    Reporter: i.reporter,
    Tags: i.tags,
    "ThreatFox ID": i.ioc_id,
  })) {
    const cell = el("div");
    cell.append(el("small", k), el("span", v || "Not reported"));
    $("facts").append(cell);
  }
  if (/^\d+$/.test(i.ioc_id)) {
    const link = el("a", "View ThreatFox record");
    link.href = "https://threatfox.abuse.ch/ioc/" + i.ioc_id + "/";
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    $("facts").append(link);
  }
  $("attach").textContent = "Add indicator to case";
  $("pivot").textContent = "Filter by " + i.malware;
  query();
  $("detail").showModal();
  $("detail").scrollTop = 0;
}
function query() {
  const spl = $("platform").selectedIndex === 1;
  if (selected.kql) {
    $("copyStatus").textContent = "";
    $("copy").disabled = false;
    $("query").textContent = spl ? selected.spl : selected.kql;
    $("note").textContent = spl
      ? "Replace YOUR_INDEX and verify CIM fields. " + (selected.note || "")
      : "Verify telemetry coverage before interpreting results.";
    return;
  }
  const result = build(selected);
  $("copyStatus").textContent = "";
  $("copy").disabled = !result;
  $("guide").textContent =
    result?.[4] || "Validate the type and value manually before investigating.";
  $("query").textContent = !result
    ? "No safe template for this value."
    : spl
      ? "index=YOUR_INDEX earliest=-7d latest=now " +
        result[2] +
        "\n| table _time host src user dest_ip dest_port dest_dns query file_name file_hash process\n| sort 0 - _time"
      : result[0] +
        "\n| where Timestamp >= ago(7d)\n| where " +
        result[1] +
        "\n| project Timestamp, DeviceName, ActionType, " +
        result[3] +
        "\n| order by Timestamp desc";
  $("note").textContent = !result
    ? ""
    : (spl
        ? "Replace YOUR_INDEX and verify CIM field mappings. "
        : "Check Defender sensor coverage. ") +
      "Query contains live values. Review before running. A match is a lead, not a verdict.";
}
function reports() {
  if (!snapshot) return;
  const q = $("find").value.toLowerCase(),
    source = $("source").value;
  $("articles").replaceChildren();
  const list = snapshot.research.filter(
    (a) =>
      (!source || source === a.source) &&
      (a.title + " " + a.summary).toLowerCase().includes(q),
  );
  $("total").textContent = list.length + " reports";
  for (const a of list) {
    const card = el("article", null, "box"),
      title = el("h2", a.title);
    try {
      const url = new URL(a.link);
      if (url.protocol === "https:") {
        const link = el("a", a.title + "");
        link.href = url.href;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        title.replaceChildren(link);
      }
    } catch {
      /* Leave untrusted URLs as plain text. */
    }
    card.append(
      el(
        "small",
        a.source +
          " · " +
          (a.timestamp ? utc(a.timestamp * 1000) + " UTC" : "Undated"),
      ),
      title,
      el("p", a.summary),
      researchPin(a),
    );
    $("articles").append(card);
  }
}
for (const play of hunts) {
  const box = el("article", null, "box"),
    open = el("button", "Open hunt");
  box.append(
    el("small", play.scope),
    el("h2", play.title),
    el("p", play.hypothesis),
    open,
  );
  if (play.technique) {
    const ref = el("a", "MITRE ATT&CK · " + play.technique, "technique");
    ref.href =
      "https://attack.mitre.org/techniques/" +
      play.technique.replace(".", "/") +
      "/";
    ref.target = "_blank";
    ref.rel = "noopener noreferrer";
    box.insertBefore(ref, open);
  }
  open.onclick = () => {
    selected = play;
    $("attach").textContent = "Use hunt in case";
    $("selected").textContent = play.title;
    $("detailLabel").textContent = "BEHAVIORAL HUNT";
    $("facts").replaceChildren(
      el("span", play.hypothesis),
      el("small", play.scope),
    );
    $("guide").textContent = play.investigate;
    $("pivot").hidden = true;
    query();
    $("detail").showModal();
    $("detail").scrollTop = 0;
  };
  $("playbooks").append(box);
}
function switchTab(research, library = false, desk = false) {
  $("desk").hidden = !desk;
  $("caseTab").setAttribute("aria-pressed", desk);

  $("hunt").setAttribute("aria-pressed", !research && !library && !desk);
  $("research").setAttribute("aria-pressed", research);
  $("title").textContent = research ? "Research library" : "Hunting workspace";
  $("label").textContent = research
    ? "OPEN SOURCES / REPORTS"
    : "THREATFOX / INDICATORS";
  $("library").setAttribute("aria-pressed", library);
  $("playbooks").hidden = !library;
  if (library) {
    $("title").textContent = "Behavioral hunts";
    $("label").textContent = "HYPOTHESES / QUERY LIBRARY";
  }
  $("workspace").hidden = research || library || desk || !rows;
  if (desk) {
    $("title").textContent = "Investigation desk";
    $("label").textContent = "ANALYSIS / CASE NOTES";
  }
  $("reports").hidden = !research;
  if (research && snapshot) reports();
}
const setMode = setupDesk(openDesk);
function openDesk(example) {
  switchTab(false, false, true);
  setMode(example);
  window.scrollTo(0, 0);
}
$("caseTab").onclick = () => switchTab(false, false, true);
$("demo").onclick = () => openDesk(true);
$("lookup").onclick = () => {
  openDesk(false);
  $("observables").focus();
};
$("attach").onclick = () => attach(selected);
$("library").onclick = () => switchTab(false, true);
$("hunt").onclick = () => switchTab(false);
$("research").onclick = () => switchTab(true);
$("find").oninput = $("source").onchange = reports;
for (const id of [...filters, "order"]) $(id).onchange = filterRows;
$("search").oninput = filterRows;
$("reset").onclick = () => {
  $("search").value = "";
  for (const id of [...filters, "order"]) $(id).selectedIndex = 0;
  filterRows();
};
$("pivot").onclick = () => {
  $("detail").close();
  $("reset").click();
  switchTab(false);
  $("family").value = selected.malware;
  filterRows();
};
for (const id of ["prev", "next"])
  $(id).onclick = () => {
    page += id === "next" ? 1 : -1;
    renderPage();
    $("count").scrollIntoView({ block: "center" });
  };
$("close").onclick = () => $("detail").close();
$("platform").onchange = query;
$("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("query").textContent);
    $("copyStatus").textContent = "Query copied.";
  } catch {
    $("copyStatus").textContent = "Select the query text to copy it manually.";
  }
};
$("download").onclick = () => {
  const indicators = matches.map(({ terms, seen, ...i }) => i);
  const file = new Blob(
    [
      JSON.stringify({
        source: "ThreatFox",
        generated_at: snapshot.generated_at,
        indicators,
      }),
    ],
    { type: "application/json" },
  );
  const link = el("a");
  link.href = URL.createObjectURL(file);
  link.download = "threatfox-" + utc(asOf).slice(0, 10) + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
};
fetch("data.json", { cache: "no-cache" })
  .then((response) => {
    if (!response.ok) throw Error("Snapshot unavailable");
    return response.json();
  })
  .then(init)
  .catch(() => {
    $("status").classList.add("stale");
    $("status").textContent =
      "Snapshot unavailable. Reload or check GitHub Actions.";
  });
