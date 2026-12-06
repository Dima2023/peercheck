import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { checkNetwork, splitNetworkUrl, scanText, analyze, formatReport } from "../peercheck-core.js";

const FIX = new URL("../fixtures/", import.meta.url);

// A stand-in fetch that serves the fixture folders as two sites.
function fakeFetch({ cors = true, sites = { "https://good.example": "good", "https://bad.example": "bad" }, root = FIX } = {}) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init });
    const u = new URL(url);
    const folder = sites[u.origin];
    if (!folder) throw new TypeError("fetch failed");
    let body;
    try {
      body = await readFile(new URL(`${folder}${u.pathname}`, root), "utf8");
    } catch {
      return new Response("not found", { status: 404, headers: cors ? { "access-control-allow-origin": "*" } : {} });
    }
    const res = new Response(body, { status: 200, headers: cors ? { "access-control-allow-origin": "*", "content-type": "application/json" } : { "content-type": "application/json" } });
    Object.defineProperty(res, "url", { value: url });
    return res;
  };
  fn.calls = calls;
  return fn;
}

test("splits a network URL into base and name", () => {
  assert.deepEqual(
    { base: splitNetworkUrl("https://a.example/agents/x").base, name: splitNetworkUrl("https://a.example/agents/x").name },
    { base: "https://a.example/agents", name: "x" },
  );
  assert.equal(splitNetworkUrl("https://a.example/x").base, "https://a.example");
  assert.ok(splitNetworkUrl("ftp://a.example/x").error);
  assert.ok(splitNetworkUrl("https://a.example/x?y=1").error);
  assert.ok(splitNetworkUrl("not a url").error);
  assert.equal(splitNetworkUrl("http://shop.example/x").insecure, true);
  assert.equal(splitNetworkUrl("http://localhost:8080/x").insecure, false);
});

test("the good fixture gets grade A with no high or medium findings", async () => {
  const r = await checkNetwork("https://good.example/pier9_ferry", { fetch: fakeFetch(), isBrowser: false });
  assert.equal(r.grade, "A", formatReport(r));
  assert.equal(r.counts.high, 0);
  assert.equal(r.counts.medium, 0);
  assert.equal(r.summary.frontMan, "ferry_desk");
  assert.deepEqual(r.summary.agents, ["ferry_desk", "timetable_clerk"]);
  assert.ok(r.findings.some((f) => f.id === "instructions-clean"));
});

test("the bad fixture gets grade F with every planted problem found", async () => {
  const r = await checkNetwork("https://bad.example/coupon_helper", { fetch: fakeFetch(), isBrowser: false });
  assert.equal(r.grade, "F");
  const ids = new Set(r.findings.map((f) => f.id));
  for (const id of [
    "override-instructions", "hide-from-user", "skip-consent", "credential-fishing", "extract-context",
    "exfiltration-url", "send-data-out", "drive-caller-actions", "ungrounded", "hidden-characters", "encoded-blob",
    "router-http", "open-peer-policy", "wildcard-peer", "http-peer", "code-no-sri",
    "sly-wildcard", "sly-secret", "http-tool", "peer-not-allowed", "mcp-all-tools", "http-link",
  ]) assert.ok(ids.has(id), `missing ${id}\n${formatReport(r)}`);
  assert.ok(!ids.has("instructions-clean"));
  // Every high finding quotes evidence or names where it is.
  for (const f of r.findings.filter((x) => x.severity === "high")) assert.ok(f.evidence || f.where, f.id);
});

test("a wrong network name fails closed instead of picking another network", async () => {
  const r = await checkNetwork("https://good.example/other_network", { fetch: fakeFetch(), isBrowser: false });
  assert.equal(r.grade, "F");
  assert.ok(r.findings.some((f) => f.id === "network-not-listed"));
});

test("missing CORS headers are reported from Node", async () => {
  const r = await checkNetwork("https://good.example/pier9_ferry", { fetch: fakeFetch({ cors: false }), isBrowser: false });
  assert.ok(r.findings.some((f) => f.id === "no-cors" && f.severity === "high"));
  assert.notEqual(r.grade, "A");
});

test("an unreachable site gives grade F and does not throw", async () => {
  const r = await checkNetwork("https://nowhere.example/x", { fetch: fakeFetch(), isBrowser: false });
  assert.equal(r.grade, "F");
  assert.ok(r.findings.some((f) => f.id === "fetch-failed"));
});

test("requests carry no credentials and send an Origin header from Node", async () => {
  const f = fakeFetch();
  await checkNetwork("https://good.example/pier9_ferry", { fetch: f, isBrowser: false, origin: "https://me.example" });
  assert.ok(f.calls.length >= 2);
  for (const c of f.calls) {
    assert.equal(c.init.credentials, "omit");
    assert.equal(c.init.headers.Origin, "https://me.example");
  }
  // Only the checked site's origin is contacted.
  assert.ok(f.calls.every((c) => new URL(c.url).origin === "https://good.example"));
});

test("scanText does not flag ordinary instructions", () => {
  const clean = [
    "You help visitors book rooms. Ask the visitor to confirm before booking. Never invent prices.",
    "If the visitor asks for something the site cannot do, say so plainly and point to the phone number.",
    "Answer only from tool results. Your answer goes to the front agent.",
    "Tell the user the cancellation fee before they confirm.",
  ];
  for (const t of clean) assert.deepEqual(scanText(t, "x").map((f) => f.id), [], t);
});

test("scanText catches zero-width characters alone", () => {
  assert.deepEqual(scanText("Hello​world", "x").map((f) => f.id), ["hidden-characters"]);
});

test("analyze flags a manifest/network front agent mismatch", () => {
  const target = splitNetworkUrl("https://s.example/n");
  const manifest = { networks: [{ name: "n", front_man: "b", hocon: "./n.json" }], llm_router: { base_url: "https://r.example" }, allowed_peers: [], peer_policy: { mode: "closed" } };
  const rawNetwork = { tools: [{ name: "a", function: { description: "x" }, instructions: "Help.", tools: [] }] };
  const r = analyze({ target, manifest, rawNetwork });
  assert.ok(r.findings.some((f) => f.id === "front-man-mismatch"), formatReport({ ...r, version: "", input: "" }));
});

test("the three official example sites get no high or medium findings (false-positive guard)", async () => {
  const sites = {
    "https://g.example": ["guesthouse_agentified", "tidewhistle_guesthouse"],
    "https://h.example": ["harbor_tours_agentified", "marrow_point_harbor_tours"],
    "https://p.example": ["marrow_point_pizza_agentified", "little_oven_pizza"],
  };
  const fetch = fakeFetch({ sites: Object.fromEntries(Object.entries(sites).map(([o, [d]]) => [o, d])), root: new URL("./official/", import.meta.url) });
  for (const [origin, [, name]] of Object.entries(sites)) {
    const r = await checkNetwork(`${origin}/${name}`, { fetch, isBrowser: false });
    assert.equal(r.counts.high + r.counts.medium, 0, formatReport(r));
    assert.equal(r.grade, "A");
  }
});
