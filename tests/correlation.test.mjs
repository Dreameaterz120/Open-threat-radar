import test from "node:test";
import assert from "node:assert/strict";
import {
  indexFeed,
  compareLines,
  report,
  defang,
} from "../docs/correlation.js";
const feed = [
  "portal.example",
  "https://files.example/Case?x=ABC",
  "192.0.2.3:443",
  "a".repeat(64),
  "portal.example",
].map((ioc_value, ioc_id) => ({ ioc_value, ioc_id }));
const lookup = indexFeed(feed);
test("exact hostname matches retain every source record", () => {
  assert.equal(lookup("PORTAL[.]example.").hits.length, 2);
  assert.equal(lookup("notportal.example").level, "No match");
  assert.equal(lookup("sub.portal.example").level, "No match");
});
test("URL paths and parameter case distinguish host-only matches", () => {
  assert.equal(lookup("hxxps://FILES[.]example/Case?x=ABC").level, "Exact");
  assert.equal(lookup("https://files.example/Case?x=abc").level, "Host only");
  assert.equal(lookup("files.example").level, "Host only");
  assert.equal(lookup("https://portal.example/").level, "Host only");
});
test("IP addresses without the matching port stay contextual", () => {
  for (const item of ["192.0.2.3:80", "192.0.2.3"])
    assert.equal(lookup(item).level, "Host only");
  assert.equal(lookup("192[.]0[.]2[.]3:443").level, "Exact");
  assert.equal(lookup("A".repeat(64)).level, "Exact");
});
test("malformed addresses, sensitive URL authority and arbitrary markup are invalid", () => {
  for (const item of [
    "user",
    "0.1.2.999",
    "01.2.3.4",
    "192.0.2.3:0",
    "https://user:pass@files.example",
    "<img src=x>",
    "http://",
    "example.org:65536",
  ])
    assert.equal(lookup(item).level, "Invalid");
});
test("local comparison ignores blanks, deduplicates and bounds work", () => {
  assert.equal(
    compareLines("portal.example\n\nportal.example\r\n", lookup).length,
    1,
  );
  assert.throws(() => compareLines(" ", lookup));
  assert.throws(() =>
    compareLines(
      Array.from({ length: 501 }, (_, n) => n + ".example").join("\n"),
      lookup,
    ),
  );
  assert.throws(() => compareLines("a".repeat(100001), lookup));
});
test("training reports stay visibly synthetic and omit live feed metadata", () => {
  const text = report(
    {
      example: true,
      items: [
        {
          type: "demo",
          label: defang("https://sample.example"),
          context: "TEST",
        },
      ],
      snapshot: "PRIVATE",
    },
    new Date(0),
  );
  assert.match(text, /SYNTHETIC EXERCISE/);
  assert.ok(text.includes("hxxps://sample[.]example"));
  assert.doesNotMatch(text, /PRIVATE/);
});
