import test from "node:test";
import assert from "node:assert/strict";
import { build } from "../docs/queries.js";
import { hunts } from "../docs/hunts.js";

const templates = (ioc_type, ioc_value) => build({ ioc_type, ioc_value });
test("Use the host only for URL pivots and exclude user info, path and query", () => {
  const [table, kql, spl] = templates(
    "url",
    "https://user@EXAMPLE.org/path?token=private",
  );
  assert.equal(table, "DeviceNetworkEvents");
  for (const q of [kql, spl]) {
    assert.ok(q.includes("example.org"));
    assert.doesNotMatch(q, /path|private|user@/);
  }
  assert.ok(kql.includes('endswith ".example.org"'));
});
test("Preserve IP and port constraints", () => {
  const [, kql, spl] = templates("ip:port", "192.0.2.1:443");
  assert.ok(kql.includes("RemotePort == 443"));
  assert.ok(spl.includes('dest_ip="192.0.2.1" dest_port=443'));
});
test("Select the right file hash field", () => {
  for (const [hash, length] of [
    ["MD5", 32],
    ["SHA1", 40],
    ["SHA256", 64],
  ]) {
    const [table, kql, spl] = templates(
      hash.toLowerCase() + "_hash",
      "a".repeat(length),
    );
    assert.equal(table, "DeviceFileEvents");
    assert.ok(kql.startsWith(hash));
    assert.ok(spl.startsWith("file_hash="));
  }
});
test("Reject malformed and unsupported indicators", () => {
  for (const [type, value] of [
    ["domain", 'x" OR *'],
    ["domain", "example.org|stats"],
    ["url", "javascript:alert(1)"],
    ["ip:port", "300.0.1.1:443"],
    ["ip:port", "192.0.2.1:65536"],
    ["sha256_hash", "abcdef"],
    ["unknown", "example.org"],
  ]) {
    assert.equal(templates(type, value), undefined);
  }
});
test("Each behavioral hunt has scoped queries and investigation guidance", () => {
  assert.ok(hunts.length >= 3);
  for (const h of hunts) {
    assert.ok(h.hypothesis && h.investigate);
    assert.match(h.kql, /Timestamp >= ago/);
    assert.match(h.spl, /index=YOUR_INDEX earliest=/);
  }
});
