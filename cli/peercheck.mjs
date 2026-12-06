#!/usr/bin/env node
// PeerCheck CLI: check an open agentic web network before you link it, or in CI before you publish.
// Usage: node cli/peercheck.mjs <network URL> [--origin https://your.site] [--json] [--fail-on high|medium|never]
import { checkNetwork, formatReport } from "../peercheck-core.js";

const args = process.argv.slice(2);
const opt = { url: null, origin: undefined, json: false, failOn: "high" };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--json") opt.json = true;
  else if (a === "--origin") opt.origin = args[++i];
  else if (a === "--fail-on") opt.failOn = args[++i];
  else if (a === "-h" || a === "--help") { opt.url = null; break; }
  else if (!opt.url) opt.url = a;
}
if (!opt.url || !["high", "medium", "never"].includes(opt.failOn)) {
  console.log("Usage: peercheck <network URL> [--origin https://your.site] [--json] [--fail-on high|medium|never]");
  process.exit(2);
}
const report = await checkNetwork(opt.url, { origin: opt.origin, isBrowser: false });
console.log(opt.json ? JSON.stringify(report, null, 2) : formatReport(report));
const bad = opt.failOn === "never" ? 0 : report.counts.high + (opt.failOn === "medium" ? report.counts.medium : 0);
process.exit(bad > 0 ? 1 : 0);
