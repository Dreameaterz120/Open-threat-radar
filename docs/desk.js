import { indexFeed, compareLines, defang, report } from "./correlation.js";

const $ = (id) => document.getElementById(id);
function tag(name, text, cls) {
  const n = document.createElement(name);
  n.textContent = text;
  if (cls) n.className = cls;
  return n;
}
function action(label, fn) {
  const b = tag("button", label);
  b.onclick = fn;
  return b;
}
const fields = {
  title: "caseName",
  hypothesis: "hypothesis",
  scope: "scope",
  notes: "notes",
  decision: "decision",
  next: "nextAction",
};
const practice = {
  title: "Unexpected invoice on FIN-042",
  hypothesis:
    "Opening an invoice caused a script process to contact an external host.",
  scope:
    "FIN-042 · 14 Oct 2026, 09:00–09:15 UTC · Process, network and file events. No email logs.",
};
const events = [
  [
    "09:03:11",
    "Process",
    "Excel opened Invoice.xlsx",
    "explorer.exe (2880) → excel.exe (4120)",
  ],
  [
    "09:03:13",
    "Process",
    "PowerShell started",
    "excel.exe (4120) → powershell.exe (6216)",
  ],
  [
    "09:03:14",
    "Process",
    "Inventory task started",
    "management-agent.exe (1208) → powershell.exe (9104)",
  ],
  [
    "09:03:16",
    "Network",
    "Connection succeeded",
    "powershell.exe (6216) → billing-sync[.]example · 192.0.2.42:443",
  ],
  [
    "09:03:19",
    "File",
    "File created in Temp",
    "powershell.exe (6216) → invoice-update.bin",
  ],
  [
    "09:03:23",
    "File",
    "Inventory report written",
    "powershell.exe (9104) → inventory.json",
  ],
];
const create = (example) => ({
  ...(example ? practice : {}),
  decision: "Investigating",
  items: [],
  example,
});
let live = create(false),
  demo = create(true),
  current = live,
  lookup,
  snapshot,
  inspect,
  showDesk;
function pin(target, item) {
  if (target.items.some((i) => i.id === item.id)) return;
  target.items.push(item);
}
function refresh() {
  $("caseCount").textContent = live.items.length || "";
  $("evidenceCount").textContent = current.items.length;
  $("evidence").replaceChildren();
  if (!current.items.length)
    $("evidence").append(
      tag(
        "p",
        current.example
          ? "Pin timeline events to support your assessment."
          : "Pin indicators, hunts or research here. Source intelligence stays separate from your observations.",
      ),
    );
  current.items.forEach((item, n) => {
    const card = tag("div", "", "entry");
    const title = tag("div", "", "row");
    const remove = action("Remove", () => {
      current.items.splice(n, 1);
      refresh();
    });
    remove.setAttribute("aria-label", "Remove " + item.label);
    title.append(tag("small", item.type), remove);
    card.append(title, tag("strong", item.label), tag("p", item.context));
    $("evidence").append(card);
  });
  document.querySelectorAll("[data-pin]").forEach((b) => {
    const added = (b.dataset.example ? demo : live).items.some(
      (i) => i.id === b.dataset.pin,
    );
    b.textContent = added ? "Pinned ✓" : "Pin";
    b.disabled = added;
  });
  progress();
}
function progress() {
  const done =
    ["title", "hypothesis", "scope", "notes", "next"].filter((k) =>
      current[k]?.trim(),
    ).length +
    Number(!!current.items.length) +
    Number(current.decision !== "Investigating");
  $("progress").textContent = done + " / 7 complete";
}
function change(example) {
  current = example ? demo : live;
  $("realCase").setAttribute("aria-pressed", !example);
  $("exercise").setAttribute("aria-pressed", example);
  $("compareBox").hidden = $("browse").hidden = example;
  $("scenario").hidden = !example;
  $("briefType").textContent = example ? "EXERCISE REPORT" : "HUNT REPORT";
  for (const [key, id] of Object.entries(fields))
    $(id).value = current[key] || "";
  refresh();
}
function pinButton(item, example = false) {
  const b = action("Pin", () => {
    pin(example ? demo : live, item);
    refresh();
  });
  b.dataset.pin = item.id;
  if (example) b.dataset.example = "true";
  if ((example ? demo : live).items.some((i) => i.id === item.id)) {
    b.disabled = true;
    b.textContent = "Pinned ✓";
  }
  return b;
}
function feedItem(i) {
  return {
    id: "ioc-" + i.ioc_id,
    type: "ThreatFox #" + i.ioc_id,
    label: defang(i.ioc_value),
    context: [
      i.malware,
      i.threat_type,
      "Confidence " + i.confidence + "%",
      "First seen " + i.first_seen + " UTC",
      "Reporter " + i.reporter,
    ].join(" · "),
  };
}
export function attach(selected) {
  const item = selected.kql
    ? {
        id: "hunt-" + selected.title,
        type: "Hunt plan",
        label: selected.title,
        context: [
          selected.scope,
          selected.hypothesis,
          selected.investigate,
        ].join(" "),
      }
    : feedItem(selected);
  pin(live, item);
  if (selected.kql) {
    if (!live.title?.trim()) live.title = selected.title;
    if (!live.hypothesis?.trim()) live.hypothesis = selected.hypothesis;
    if (!live.scope?.trim()) live.scope = selected.scope;
  }
  $("detail").close();
  showDesk(false);
}
export function researchPin(a) {
  return pinButton({
    id: "report-" + (a.link || a.title),
    type: "Research · " + a.source,
    label: a.title,
    context:
      a.published +
      " · " +
      (/^https:\/\//i.test(a.link)
        ? defang(a.link)
        : "Source link unavailable"),
  });
}
export function loadFeed(data, open) {
  lookup = indexFeed(data.indicators);
  snapshot = data.generated_at;
  inspect = open;
  $("compare").disabled = false;
  $("ready").textContent =
    data.indicators.length.toLocaleString("en-US") + " feed records";
}
function clearResults() {
  $("comparisons").replaceChildren();
  $("summary").textContent = "";
}
function compare() {
  clearResults();
  let results;
  try {
    results = compareLines($("observables").value, lookup);
  } catch (e) {
    $("summary").textContent = e.message;
    return;
  }
  const levels = ["Exact", "Host only", "No match", "Invalid"];
  $("summary").textContent = levels
    .map(
      (level) => level + " " + results.filter((i) => i.level === level).length,
    )
    .join("  ·  ");
  $("comparisons").append(
    tag(
      "small",
      "Host only means the hostname or IP matches, but the path, port or format differs. No match does not establish safety.",
    ),
  );
  results.sort((a, b) => levels.indexOf(a.level) - levels.indexOf(b.level));
  for (const { level, value, hits } of results) {
    const entry = tag("div", "", "entry");
    const header = tag("div", "", "row");
    const item = {
      id: "lookup-" + value,
      type: "Local comparison · " + level,
      label: defang(value),
      context: hits.length
        ? hits.length +
          " feed record(s). " +
          hits
            .slice(0, 5)
            .map((i) => "ThreatFox #" + i.ioc_id + " · " + i.malware)
            .join(", ") +
          (hits.length > 5 ? " (first five shown)" : "")
        : "No corresponding record in this snapshot.",
    };
    header.append(
      tag(
        "small",
        level,
        level === "Exact" ? "high" : level === "Host only" ? "amber" : "",
      ),
    );
    if (level !== "Invalid") header.append(pinButton(item));
    entry.append(header, tag("strong", item.label));
    if (hits.length) {
      const details = tag("details", "");
      details.append(
        tag(
          "summary",
          hits.length +
            " related record(s)" +
            (hits.length > 20 ? " · first 20 shown" : ""),
        ),
      );
      for (const i of hits.slice(0, 20))
        details.append(
          action(
            i.malware + " · #" + i.ioc_id + " · " + defang(i.ioc_value),
            () => inspect(i),
          ),
        );
      entry.append(details);
    }
    $("comparisons").append(entry);
  }
}
export function setupDesk(open) {
  showDesk = open;
  for (const [key, id] of Object.entries(fields)) {
    $(id).autocomplete = "off";
    $(id).spellcheck = false;
    $(id).oninput = () => {
      current[key] = $(id).value;
      progress();
    };
  }
  $("realCase").onclick = () => change(false);
  $("exercise").onclick = () => change(true);
  $("compare").onclick = compare;
  $("observables").oninput = clearResults;
  $("wipe").onclick = () => {
    $("observables").value = "";
    clearResults();
  };
  $("browse").onclick = () => {
    $("hunt").click();
    $("search").focus();
  };
  $("exportCase").onclick = () => {
    const blob = new Blob([report({ ...current, snapshot })], {
      type: "text/plain;charset=utf-8",
    });
    const a = tag("a", "");
    a.href = URL.createObjectURL(blob);
    a.download =
      (current.example ? "practice" : "hunt") +
      "-report-" +
      new Date().toISOString().slice(0, 10) +
      ".txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  };
  $("clearCase").onclick = () => {
    if (!confirm("Reset this case and remove its notes and pins?")) return;
    if (current.example) demo = create(true);
    else {
      live = create(false);
      $("wipe").click();
    }
    change(current.example);
  };
  for (const [time, type, label, context] of events) {
    const event = tag("div", "", "event");
    const info = tag("div", "");
    info.append(tag("small", type), tag("strong", label), tag("p", context));
    event.append(
      tag("time", time),
      info,
      pinButton(
        {
          id: time,
          type: "Simulated " + type,
          label: time + " UTC · " + label,
          context,
        },
        true,
      ),
    );
    $("timeline").append(event);
  }
  change(false);
  return change;
}
