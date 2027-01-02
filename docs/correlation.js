// Local correlation only. Preserve URL paths and query case, never resolve a host.
function parse(value) {
  const raw = String(value ?? "")
    .trim()
    .replaceAll("[.]", ".")
    .replace(/^hxxp/i, "http");
  if (!raw || raw.length > 4096 || /[\u0000-\u0020\\]/.test(raw)) return;
  if (/^https?:\/\//i.test(raw)) {
    try {
      const url = new URL(raw);
      if (url.username || url.password) return;
      return {
        exact: url.href,
        host: url.hostname.toLowerCase().replace(/\.$/, ""),
      };
    } catch {
      return;
    }
  }
  if (/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(raw))
    return { exact: raw.toLowerCase() };
  const [addr, port, ...extra] = raw.split(":");
  if (
    extra.length ||
    (port !== undefined &&
      (!/^\d{1,5}$/.test(port) || +port < 1 || +port > 65535))
  )
    return;
  const host = addr.toLowerCase().replace(/\.$/, "");
  if (!host.includes(".") || host.length > 253) return;
  if (/^[0-9.]+$/.test(host)) {
    if (
      host.split(".").length !== 4 ||
      host.split(".").some((o) => !/^(0|[1-9]\d{0,2})$/.test(o) || +o > 255)
    )
      return;
  } else if (
    !host
      .split(".")
      .every((x) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))
  )
    return;
  return { exact: host + (port ? ":" + Number(port) : ""), host };
}
export function indexFeed(rows) {
  const exact = new Map(),
    hosts = new Map();
  function add(map, key, row) {
    if (!key) return;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(row);
  }
  for (const row of rows) {
    const key = parse(row.ioc_value);
    if (!key) continue;
    add(exact, key.exact, row);
    add(hosts, key.host, row);
  }
  return (value) => {
    const key = parse(value);
    if (!key) return { level: "Invalid", hits: [] };
    if (exact.has(key.exact))
      return { level: "Exact", hits: exact.get(key.exact) };
    if (hosts.has(key.host))
      return { level: "Host only", hits: hosts.get(key.host) };
    return { level: "No match", hits: [] };
  };
}

export function compareLines(text, lookup) {
  if (text.length > 100000) throw Error("Limit input to 100,000 characters.");
  const lines = [
    ...new Set(
      text
        .split(/\r?\n/)
        .map((x) => x.trim())
        .filter(Boolean),
    ),
  ];
  if (!lines.length || lines.length > 500)
    throw Error("Enter 1 to 500 distinct lines.");
  return lines.map((value) => ({ value, ...lookup(value) }));
}

export function defang(value) {
  return String(value).replace(/^http/i, "hxxp").replaceAll(".", "[.]");
}

export function report(
  { title, hypothesis, scope, notes, decision, next, items, snapshot, example },
  now = new Date(),
) {
  const clean = (s) =>
    String(s || "Not recorded").replace(
      /[\u0000-\u0008\u000b-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g,
      " ",
    );
  return [
    "OPEN THREAT RADAR   /   HUNT REPORT",
    example ? "SYNTHETIC EXERCISE — no real incident" : "ANALYST WORKING NOTES",
    "Exported UTC    " + now.toISOString(),
    "Feed snapshot   " + (example ? "Not used" : snapshot || "Unavailable"),
    "",
    clean(title),
    "",
    "DECISION",
    clean(decision),
    "",
    "HYPOTHESIS",
    clean(hypothesis),
    "",
    "SCOPE AND COVERAGE",
    clean(scope),
    "",
    "EVIDENCE AND SOURCES (" + items.length + ")",
    ...items.map(
      (item, n) =>
        String(n + 1).padStart(2, "0") +
        "  [" +
        clean(item.type) +
        "] " +
        clean(item.label) +
        "\n    " +
        clean(item.context),
    ),
    "",
    "ANALYST ASSESSMENT",
    clean(notes),
    "",
    "NEXT ACTION",
    clean(next),
    "",
    "Feed matches require independent validation. No match does not establish safety.",
    "Review sensitive content before sharing.",
  ].join("\n");
}
