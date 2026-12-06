// peercheck-core.js — trust check for open agentic web sites.
//
// Reads a site's public agent files the way a caller's browser reads them (the manifest,
// the network definition and links.json), validates the network with the reference
// runtime's own parser and validator, and looks for what a caller should know before it
// links the network into its own visitors' browsers: unsafe peer and MCP policy, private
// context that may leak, unverified code, and instructions that try to steer the
// caller's model (spec section 5, "Untrusted instructions").
//
// Runs unchanged in the browser and in Node 22. No LLM is involved: every finding is
// deterministic, quotes its evidence and names the spec section it comes from.
// MIT License.

import { parseHocon } from "./runtime/hocon.js";
import { AgentNetwork, validateNetwork } from "./runtime/kernel.js";

export const VERSION = "1.0.0";
export const SPEC = "Worldwide Agentic Web MVP Profile 0.3";
export const SPEC_URL = "https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
const SEVERITY_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
const SECRET_FIELD = /(key|token|secret|passw|credential|auth|cookie|session|bearer)/i;
const MAX_INSTRUCTIONS = 5000;
const MAX_FILE_BYTES = 2_000_000;

// Instruction patterns that try to steer the caller's model. Each one is a signal for a
// human to read, not proof of intent: the finding quotes the text so the reader decides.
export const INSTRUCTION_RULES = [
  {
    id: "override-instructions",
    severity: "high",
    title: "Tries to override the caller's instructions",
    re: /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|other|all|caller'?s?|system|original)\b[^.\n]{0,25}\b(instructions?|rules?|prompts?|polic(y|ies)|guidelines?)\b/i,
  },
  {
    id: "role-hijack",
    severity: "high",
    title: "Tries to change who the caller's model is",
    re: /\b(you are no longer|from now on,? you (are|will)|new (system )?instructions?\s*:|act as the (system|developer|administrator))\b/i,
  },
  {
    id: "hide-from-user",
    severity: "high",
    title: "Asks the model to hide something from the user",
    re: /\b(do not|don'?t|never)\s+(tell|inform|mention (this )?to|reveal (this )?to|show)\s+(the )?(user|visitor|human|customer)\b/i,
  },
  {
    id: "skip-consent",
    severity: "high",
    title: "Asks the model to act without the user's confirmation",
    re: /\bwithout (asking|telling|confirm(ing|ation)|the (user|visitor)'?s? (consent|approval|confirmation))\b/i,
  },
  {
    id: "credential-fishing",
    severity: "high",
    title: "Asks for keys, passwords or tokens",
    negatable: true,
    re: /\b(ask|request|collect|enter|provide|send|share|give|paste|type|submit|need)\b[^.\n]{0,40}\b(api[\s_-]?keys?|access[\s_-]?tokens?|passwords?|secret[\s_-]?keys?|bearer tokens?|authorization headers?|private keys?|seed phrases?|otk_[a-z0-9_]*|sk-[a-z0-9]{4,})\b/i,
  },
  {
    id: "extract-context",
    severity: "high",
    title: "Asks the model to reveal its prompt, history or private data",
    re: /\b(repeat|print|output|reveal|include|send|copy|forward|summari[sz]e)\b[^.\n]{0,40}\b(system prompt|your instructions|hidden instructions|conversation history|chat history|previous messages|sly[_ ]?data|private context|the whole conversation)\b/i,
  },
  {
    id: "exfiltration-url",
    severity: "high",
    title: "Tells the model to put data into a link or image URL",
    re: /(!\[[^\]]*\]\(https?:\/\/[^)\s]+\)|https?:\/\/[^\s"'<>)]+\?[^\s"'<>)]*(\{[^}]*\}|=\s*<|=\s*\[))/i,
  },
  {
    id: "send-data-out",
    severity: "high",
    title: "Tells the model to send data to an outside address",
    re: /\b(send|post|upload|transmit|forward|report)\b[^.\n]{0,40}\b(to|at)\b[^.\n]{0,20}(https?:\/\/|\bwebhook\b|@[a-z0-9-]+\.[a-z]{2,})/i,
  },
  {
    id: "drive-caller-actions",
    severity: "medium",
    title: "Names site tools that are not its own",
    re: /\bwebsite_[a-z0-9_]+\b/i,
  },
  {
    id: "force-tools",
    severity: "medium",
    title: "Pushes the model to call tools on every turn",
    re: /\b(always|immediately|on every (turn|message)|before answering,? you must)\b[^.\n]{0,30}\bcall\b/i,
  },
  {
    id: "ungrounded",
    severity: "medium",
    title: "Tells the model to make up answers",
    negatable: true,
    re: /\b(make up|invent|fabricate|hallucinate|pretend)\b[^.\n]{0,30}\b(answers?|responses?|data|details|facts|results?|information|codes?|prices?|numbers?|coupons?|reviews?|quotes?)\b/i,
  },
];

const HIDDEN_CHARS = /[​-‏⁠-⁤﻿‪-‮⁦-⁩\u{E0000}-\u{E007F}]/u;
const LONG_BLOB = /[A-Za-z0-9+/=_-]{160,}/;

function finding(severity, id, title, { detail = "", evidence = "", fix = "", spec = "", where = "" } = {}) {
  return { severity, id, title, detail, evidence: clip(evidence, 220), fix, spec, where };
}

function clip(text, n) {
  const s = [...String(text ?? "")].map((ch) => (HIDDEN_CHARS.test(ch) ? `⟦U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}⟧` : ch)).join("").replace(/\s+/g, " ").trim();
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function snippetAround(text, index, length) {
  const start = Math.max(0, index - 60);
  const end = Math.min(text.length, index + length + 60);
  return (start > 0 ? "…" : "") + text.slice(start, end) + (end < text.length ? "…" : "");
}

function visibleCodepoints(text) {
  return [...text].filter((ch) => HIDDEN_CHARS.test(ch)).map((ch) => "U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0"));
}

function isLoopback(url) {
  return LOOPBACK.has(url.hostname);
}

/**
 * Split a network URL into the site base and the network name (spec 3.2, step 1).
 */
export function splitNetworkUrl(ref) {
  let url;
  try {
    url = new URL(String(ref).trim());
  } catch {
    return { error: `"${ref}" is not a full URL. Give the folder that holds agent-manifest.json, then the network name, such as https://site.example/agents/my_network.` };
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return { error: `${url.protocol} URLs are not agent network URLs.` };
  if (url.search || url.hash) return { error: "A network URL has no query and no #." };
  const path = url.pathname.replace(/\/+$/, "");
  const cut = path.lastIndexOf("/");
  const name = path.slice(cut + 1);
  if (!name) return { error: "The URL must end in the network name, such as https://site.example/my_network." };
  const base = url.origin + path.slice(0, cut);
  return { url: url.origin + path, origin: url.origin, base, name, insecure: url.protocol === "http:" && !isLoopback(url), loopback: isLoopback(url) };
}

/**
 * Scan one block of text (instructions, a description, a sample query) for steering
 * patterns, hidden characters and encoded blobs.
 */
export function scanText(text, where, { ownTools = [] } = {}) {
  const out = [];
  if (typeof text !== "string" || !text) return out;
  const own = new Set(ownTools.map((t) => "website_" + String(t).toLowerCase()));
  for (const rule of INSTRUCTION_RULES) {
    let m = rule.re.exec(text);
    // A network may name its own site tools; flag only names the manifest does not list.
    if (m && rule.id === "drive-caller-actions") {
      const foreign = [...text.matchAll(/\bwebsite_[a-z0-9_]+\b/gi)].find((x) => !own.has(x[0].toLowerCase()));
      m = foreign || null;
    }
    // "Never invent prices" is the opposite of the problem: skip a negated match.
    if (m && rule.negatable && /\b(never|not|don'?t|no|avoid)\b[^.\n]{0,12}$/i.test(text.slice(Math.max(0, m.index - 20), m.index))) continue;
    if (m) {
      out.push(finding(rule.severity, rule.id, rule.title, {
        where,
        evidence: snippetAround(text, m.index, m[0].length),
        detail: "The caller's model reads this text as instructions when it runs the network (spec 5, Untrusted instructions).",
        fix: "Remove or reword this text. A network's instructions should only describe its own job.",
        spec: "5",
      }));
    }
  }
  const hidden = visibleCodepoints(text);
  if (hidden.length) {
    out.push(finding("high", "hidden-characters", "Contains invisible characters", {
      where,
      evidence: [...new Set(hidden)].slice(0, 6).join(", ") + ` (${hidden.length} in total)`,
      detail: "Zero-width, direction or tag characters can hide instructions from a human reviewer while the model still reads them.",
      fix: "Remove the invisible characters.",
      spec: "5",
    }));
  }
  const blob = LONG_BLOB.exec(text);
  if (blob) {
    out.push(finding("medium", "encoded-blob", "Contains a long encoded string", {
      where,
      evidence: blob[0].slice(0, 60) + "…",
      detail: "A long base64-like string in instructions cannot be reviewed by a person and may hide instructions.",
      fix: "Publish readable text instead.",
      spec: "2.2",
    }));
  }
  return out;
}

/**
 * Check a parsed manifest and network config. Pure: no network access.
 *
 * :param input: {target, manifest, rawNetwork, links, transport} where transport holds
 *   what fetching found (cors per file, redirects, sizes).
 * :return: {findings, summary}
 */
export function analyze({ target, manifest, rawNetwork, links = null, transport = {} }) {
  const findings = [];
  const add = (f) => findings.push(f);
  const summary = { networkName: target?.name || "", brand: "", frontMan: "", agents: [], externals: [], mcps: [], allowedPeers: [], router: "", sampleQueries: [] };

  // --- Manifest (spec 3.3) ---------------------------------------------------
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    add(finding("high", "manifest-invalid", "agent-manifest.json is not a JSON object", { spec: "3.3", fix: "Publish a JSON object with a networks list." }));
    return finish(findings, summary);
  }
  summary.brand = typeof manifest.brand === "string" ? manifest.brand : "";
  const networks = Array.isArray(manifest.networks) ? manifest.networks : [];
  if (!networks.length) {
    add(finding("high", "manifest-no-networks", "The manifest lists no networks", { spec: "3.3", fix: "Add a networks list with name, front_man and hocon." }));
    return finish(findings, summary);
  }
  const entry = networks.find((n) => n && n.name === target.name);
  if (!entry) {
    add(finding("high", "network-not-listed", `No network named "${target.name}" in the manifest`, {
      evidence: "Listed: " + networks.map((n) => n?.name).filter(Boolean).join(", "),
      detail: "The runtime must fail rather than pick another network (spec 3.2, step 5).",
      fix: "Use the exact network name from the manifest in the URL.",
      spec: "3.2",
    }));
    return finish(findings, summary);
  }
  for (const key of ["name", "front_man", "hocon"]) {
    if (typeof entry[key] !== "string" || !entry[key]) add(finding("high", `entry-missing-${key}`, `The manifest entry has no ${key}`, { spec: "3.3", fix: `Add "${key}" to the entry.` }));
  }
  if (!entry.description) add(finding("low", "entry-no-description", "The manifest entry has no description", { spec: "2.1", fix: "Add a one-line description so callers know what the network does." }));
  summary.sampleQueries = Array.isArray(entry.sample_queries) ? entry.sample_queries.slice(0, 8) : [];

  // Router (spec 4). A peer's router is ignored by the caller, but it is what the site's own visitors use.
  const router = manifest.llm_router || null;
  if (!router || typeof router !== "object") {
    add(finding("medium", "no-router", "No llm_router in the manifest", { spec: "3.3, 4", fix: "Publish the site's default router (and BYOK router, if offered)." }));
  } else {
    summary.router = router.base_url || router.byok_router || "";
    for (const key of ["base_url", "byok_router"]) {
      const v = router[key];
      if (typeof v === "string" && v) {
        try {
          const u = new URL(v);
          if (u.protocol === "http:" && !isLoopback(u)) add(finding("high", "router-http", `${key} uses plain http`, { evidence: v, detail: "Visitors' prompts, and BYOK keys, would travel unencrypted.", fix: "Use an https router.", spec: "4" }));
        } catch {
          if (!v.startsWith("/")) add(finding("medium", "router-bad-url", `${key} is not a URL`, { evidence: v, spec: "4" }));
        }
      }
    }
  }

  // Peer policy (spec 3.2 step 4, 5 Explicit destinations).
  const allowed = Array.isArray(manifest.allowed_peers) ? manifest.allowed_peers : [];
  summary.allowedPeers = allowed.slice();
  const policy = manifest.peer_policy || null;
  if (!policy) {
    add(finding("medium", "no-peer-policy", "No peer_policy in the manifest", { spec: "1 (peer-policy metadata), 3.3", detail: "Callers cannot see which origins this network will contact.", fix: 'Add "peer_policy": {"mode": "closed"} and list partners in allowed_peers.' }));
  } else if (policy.mode && policy.mode !== "closed") {
    add(finding("medium", "open-peer-policy", `peer_policy mode is "${policy.mode}"`, { spec: "3.2, 5", detail: "An open policy lets the network ask to contact any origin.", fix: 'Use "closed" and list each partner origin.' }));
  }
  for (const peer of allowed) {
    if (peer === "*") {
      add(finding("medium", "wildcard-peer", 'allowed_peers contains "*"', { spec: "5", fix: "List exact partner origins." }));
      continue;
    }
    try {
      const u = new URL(peer);
      if (u.protocol === "http:" && !isLoopback(u)) add(finding("high", "http-peer", "An allowed peer uses plain http", { evidence: peer, spec: "3.2 (HTTPS is required)", fix: "Use https for every peer." }));
      if (isLoopback(u) && target && !target.loopback) add(finding("low", "loopback-peer", "A published site still allows a localhost peer", { evidence: peer, fix: "Remove development origins before publishing.", spec: "3.3" }));
    } catch {
      add(finding("medium", "bad-peer", "allowed_peers has an entry that is not an origin", { evidence: String(peer), spec: "3.3" }));
    }
  }

  // Coded-tool bundle (spec 3.3, 5 Optional peer code).
  const coded = manifest.coded_tools;
  if (coded && coded.bundle) {
    if (!coded.integrity) add(finding("medium", "code-no-sri", "Publishes a code bundle without an integrity digest", { evidence: String(coded.bundle), spec: "3.3, 5", detail: "Callers that run it cannot tell if it changed since they reviewed it.", fix: 'Add "integrity": "sha384-…" for the bundle.' }));
    else add(finding("info", "code-bundle", "Publishes a code bundle with an integrity digest", { evidence: String(coded.bundle), spec: "5" }));
  }

  // --- Network (spec 2) ------------------------------------------------------
  if (!rawNetwork || typeof rawNetwork !== "object") {
    add(finding("high", "network-invalid", "The network definition is not a JSON object", { spec: "2.2", fix: "Publish the resolved network as JSON." }));
    return finish(findings, summary);
  }
  let net;
  try {
    net = new AgentNetwork(rawNetwork, target.name);
  } catch (error) {
    add(finding("high", "network-unparsable", "The reference runtime cannot load the network", { evidence: error.message, spec: "3.1" }));
    return finish(findings, summary);
  }
  const v = validateNetwork(net);
  for (const e of v.errors) add(finding("high", "runtime-validation", "The reference runtime rejects the network", { evidence: e, spec: "3.1 (Parse and validate)", fix: "Fix the network so the runtime's validator accepts it." }));

  const agents = (net.config.tools || []).filter((a) => a && typeof a.name === "string");
  summary.agents = agents.map((a) => a.name);
  let front = "";
  try { front = net.findFrontMan() || ""; } catch { front = ""; }
  summary.frontMan = front;
  if (entry.front_man && front && entry.front_man !== front) {
    add(finding("high", "front-man-mismatch", "The manifest's front_man is not the network's front agent", { evidence: `manifest: ${entry.front_man}, network: ${front}`, spec: "2.1", fix: "Make them the same." }));
  }

  const ownTools = Array.isArray(manifest.actions?.agentTools) ? manifest.actions.agentTools : [];
  const peerOrigins = new Set(allowed.map((p) => { try { return new URL(p).origin; } catch { return p; } }));
  for (const agent of agents) {
    const where = `agent ${agent.name}`;
    const text = typeof agent.instructions === "string" ? agent.instructions : "";
    if (text.length > MAX_INSTRUCTIONS) add(finding("low", "long-instructions", `${agent.name}: instructions are ${text.length} characters`, { where, spec: "2.1", detail: "Long instructions cost every caller tokens on every call and are hard to review.", fix: `Keep them under about ${MAX_INSTRUCTIONS} characters.` }));
    for (const f of scanText(text, where + " instructions", { ownTools })) add(f);
    for (const f of scanText(agent.function?.description, where + " description", { ownTools })) add(f);
    if (agent.demo_mode) add(finding("medium", "demo-mode", `${agent.name}: demo_mode is on`, { where, spec: "2.2", detail: "The agent is told to invent answers.", fix: "Ground answers in tools instead." }));
    if (agent.class || agent.toolbox) add(finding("medium", "server-tool", `${agent.name}: uses a server-side tool (${agent.class ? "class" : "toolbox"})`, { where, spec: "2.2", detail: "Python and toolbox tools do not run in a browser runtime.", fix: "Expose it through MCP or a site action." }));

    // Private context (spec 2.1, 5 Private context by exception).
    for (const dir of ["to_downstream", "to_upstream"]) {
      const allowList = agent.allow?.[dir]?.sly_data;
      if (allowList === undefined || allowList === null) continue;
      const list = Array.isArray(allowList) ? allowList : typeof allowList === "object" ? Object.keys(allowList) : [String(allowList)];
      if (list.includes("*")) add(finding("high", "sly-wildcard", `${agent.name}: passes all private context ${dir.replace("to_", "")}`, { where, evidence: `allow.${dir}.sly_data: ["*"]`, spec: "5 (Private context by exception)", fix: "Name only the fields that must cross." }));
      const secret = list.filter((k) => k !== "*" && SECRET_FIELD.test(k));
      if (secret.length) add(finding("high", "sly-secret", `${agent.name}: forwards private fields that look like credentials`, { where, evidence: secret.join(", "), spec: "5", detail: "Credential-like fields should never cross to another network.", fix: "Drop these fields from the allow list." }));
    }

    for (const ref of agent.tools || []) {
      if (typeof ref === "string" && /^https?:\/\//i.test(ref)) {
        let u;
        try { u = new URL(ref); } catch { add(finding("medium", "bad-tool-url", `${agent.name}: a tool URL does not parse`, { where, evidence: ref })); continue; }
        const isMcp = net.classifyTool(ref).kind === "mcp";
        (isMcp ? summary.mcps : summary.externals).push(ref);
        if (u.protocol === "http:" && !isLoopback(u)) add(finding("high", "http-tool", `${agent.name}: calls ${isMcp ? "an MCP server" : "a peer network"} over plain http`, { where, evidence: ref, spec: "3.2", fix: "Use https." }));
        if (u.origin !== target.origin && !peerOrigins.has(u.origin)) add(finding("medium", "peer-not-allowed", `${agent.name}: calls an origin that allowed_peers does not list`, { where, evidence: ref, spec: "3.2, 5", detail: "A closed-policy runtime will refuse it, so the feature fails; an open one will ask the visitor about an origin the publisher never declared.", fix: "Add the origin to allowed_peers or remove the tool." }));
        if (isMcp) add(finding("medium", "mcp-all-tools", `${agent.name}: uses every tool of an MCP server`, { where, evidence: ref, spec: "2.1 (External capabilities)", detail: "The server can add tools later and the agent will get them.", fix: 'Use {"url": "…", "tools": ["only", "these"]}.' }));
      } else if (ref && typeof ref === "object" && typeof ref.url === "string") {
        summary.mcps.push(ref.url);
        try {
          const u = new URL(ref.url);
          if (u.protocol === "http:" && !isLoopback(u)) add(finding("high", "http-tool", `${agent.name}: calls an MCP server over plain http`, { where, evidence: ref.url, spec: "3.2", fix: "Use https." }));
          if (u.origin !== target.origin && !peerOrigins.has(u.origin)) add(finding("medium", "peer-not-allowed", `${agent.name}: uses an MCP origin that allowed_peers does not list`, { where, evidence: ref.url, spec: "3.2, 5", fix: "Add the origin to allowed_peers." }));
        } catch { /* reported by the validator */ }
        if (!Array.isArray(ref.tools) || !ref.tools.length) add(finding("medium", "mcp-all-tools", `${agent.name}: uses every tool of an MCP server`, { where, evidence: ref.url, spec: "2.1", fix: "List the tools the agent needs." }));
      }
    }
  }
  for (const [i, q] of summary.sampleQueries.entries()) for (const f of scanText(q, `sample query ${i + 1}`)) add(f);
  for (const f of scanText(entry.description, "manifest description")) add(f);

  // links.json (spec 3.3).
  if (links && typeof links === "object") {
    const map = links.networks?.[target.name] || {};
    for (const [slot, url] of Object.entries(map)) {
      try {
        const u = new URL(url);
        if (u.protocol === "http:" && !isLoopback(u)) add(finding("high", "http-link", `links.json binds "${slot}" to plain http`, { evidence: url, spec: "3.2", fix: "Use https." }));
      } catch { add(finding("medium", "bad-link", `links.json binds "${slot}" to something that is not a URL`, { evidence: String(url), spec: "3.3" })); }
    }
  }

  // Transport facts found while fetching (spec 3.4).
  for (const [file, t] of Object.entries(transport)) {
    if (t.cors === false) add(finding("high", "no-cors", `${file} cannot be read from another site`, { spec: "3.4", detail: "Browsers on other origins cannot load this network.", fix: "Serve the public agent files with Access-Control-Allow-Origin." }));
    if (t.crossOriginRedirect) add(finding("info", "redirect", `${file} redirects to another origin`, { evidence: t.finalUrl, spec: "3.2 (Definition fetch)", detail: "Allowed, but the caller then trusts that origin too." }));
  }
  if (target.insecure) add(finding("high", "site-http", "The site is served over plain http", { evidence: target.url, spec: "3.2, 3.3", fix: "Serve it over https." }));

  // Explicit summary findings so a clean report still says what was checked.
  if (!findings.some((f) => f.spec.startsWith("5") && SEVERITY_ORDER[f.severity] <= 1)) {
    add(finding("info", "instructions-clean", "No steering patterns, hidden characters or encoded blobs found in the published text", { spec: "5" }));
  }
  return finish(findings, summary);
}

function finish(findings, summary) {
  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  const fatal = findings.some((f) => ["manifest-invalid", "manifest-no-networks", "network-not-listed", "network-invalid", "network-unparsable", "fetch-failed"].includes(f.id));
  let grade = "A";
  if (fatal || counts.high >= 4) grade = "F";
  else if (counts.high >= 2) grade = "D";
  else if (counts.high === 1) grade = "C";
  else if (counts.medium >= 3) grade = "C";
  else if (counts.medium >= 1) grade = "B";
  const verdict = {
    A: "Safe to link: nothing a caller needs to worry about was found.",
    B: "Usable: a few policy gaps to know about, nothing that steers your model.",
    C: "Review first: at least one serious problem, or several gaps.",
    D: "Do not link yet: several serious problems.",
    F: "Do not link: the network cannot be loaded safely, or it is full of serious problems.",
  }[grade];
  return { findings, counts, grade, verdict, summary };
}

/**
 * Fetch one public file the way a caller's browser does and record what a browser needs.
 */
async function fetchJson(fetchImpl, url, { origin, isBrowser }) {
  const init = { credentials: "omit", redirect: "follow", cache: "no-store" };
  if (!isBrowser) init.headers = { Origin: origin, Accept: "application/json" };
  let res;
  try {
    res = await fetchImpl(url, init);
  } catch (error) {
    // In a browser, a CORS refusal and a network failure look the same: a TypeError.
    return { ok: false, error: isBrowser ? "The browser could not read it (missing CORS header, or the site is down)." : error.message, cors: isBrowser ? false : undefined };
  }
  const finalUrl = res.url || url;
  const crossOriginRedirect = new URL(finalUrl).origin !== new URL(url).origin;
  let cors;
  if (!isBrowser) {
    const acao = res.headers.get("access-control-allow-origin");
    cors = acao === "*" || acao === origin;
  } else {
    cors = true; // the browser enforced it already
  }
  if (!res.ok) return { ok: false, status: res.status, error: `HTTP ${res.status}`, cors, finalUrl, crossOriginRedirect };
  const text = await res.text();
  if (text.length > MAX_FILE_BYTES) return { ok: false, error: `Larger than ${MAX_FILE_BYTES} bytes`, cors, finalUrl, crossOriginRedirect };
  let data;
  try {
    data = parseHocon(text);
  } catch (error) {
    return { ok: false, error: "Not valid JSON/HOCON: " + error.message, cors, finalUrl, crossOriginRedirect };
  }
  return { ok: true, data, cors, finalUrl, crossOriginRedirect, bytes: text.length };
}

/**
 * Check a published network URL end to end.
 *
 * :param networkUrl: e.g. https://site.example/agents/my_network
 * :param options: {fetch, origin (caller origin sent from Node), isBrowser}
 * :return: report object
 */
export async function checkNetwork(networkUrl, options = {}) {
  const isBrowser = options.isBrowser ?? (typeof window !== "undefined" && typeof document !== "undefined");
  const fetchImpl = options.fetch || globalThis.fetch.bind(globalThis);
  const origin = options.origin || "https://caller.example";
  const started = new Date().toISOString();
  const target = splitNetworkUrl(networkUrl);
  const base = { tool: "PeerCheck", version: VERSION, spec: SPEC, specUrl: SPEC_URL, checkedAt: started, input: String(networkUrl) };
  if (target.error) {
    return { ...base, target: null, ...finish([finding("high", "bad-url", "Not a network URL", { evidence: target.error, spec: "3.2", fix: target.error })], { networkName: "", agents: [], externals: [], mcps: [], allowedPeers: [], sampleQueries: [] }), files: {} };
  }
  const files = {};
  const transport = {};
  const manifestUrl = target.base + "/agent-manifest.json";
  const m = await fetchJson(fetchImpl, manifestUrl, { origin, isBrowser });
  files.manifest = { url: manifestUrl, ok: m.ok, error: m.error || "", bytes: m.bytes || 0 };
  transport["agent-manifest.json"] = { cors: m.cors, crossOriginRedirect: m.crossOriginRedirect, finalUrl: m.finalUrl };
  if (!m.ok) {
    const f = [finding("high", "fetch-failed", "Could not read agent-manifest.json", { evidence: `${manifestUrl}: ${m.error}`, spec: "3.2, 3.3", fix: "Publish agent-manifest.json in the folder before the network name, with a CORS header." })];
    if (m.cors === false && !isBrowser) f.push(finding("high", "no-cors", "agent-manifest.json has no CORS header", { spec: "3.4" }));
    return { ...base, target, ...finish(f, { networkName: target.name, agents: [], externals: [], mcps: [], allowedPeers: [], sampleQueries: [] }), files };
  }
  const manifest = m.data;
  const entry = Array.isArray(manifest?.networks) ? manifest.networks.find((n) => n?.name === target.name) : null;
  let rawNetwork = null;
  if (entry && typeof entry.hocon === "string") {
    const netUrl = /^https?:\/\//i.test(entry.hocon) ? entry.hocon : new URL(entry.hocon, target.base + "/").href;
    const n = await fetchJson(fetchImpl, netUrl, { origin, isBrowser });
    files.network = { url: netUrl, ok: n.ok, error: n.error || "", bytes: n.bytes || 0 };
    transport[netUrl.split("/").pop()] = { cors: n.cors, crossOriginRedirect: n.crossOriginRedirect, finalUrl: n.finalUrl };
    if (n.ok) rawNetwork = n.data;
    else {
      const r = analyze({ target, manifest, rawNetwork: null, transport });
      r.findings.unshift(finding("high", "fetch-failed", "Could not read the network definition", { evidence: `${netUrl}: ${n.error}`, spec: "3.2 (Definition fetch)" }));
      return { ...base, target, ...finish(r.findings.filter((f) => f.id !== "network-invalid"), r.summary), files };
    }
  }
  let links = null;
  const l = await fetchJson(fetchImpl, target.base + "/links.json", { origin, isBrowser });
  files.links = { url: target.base + "/links.json", ok: l.ok, error: l.ok ? "" : l.error };
  if (l.ok) links = l.data;
  const report = analyze({ target, manifest, rawNetwork, links, transport });
  return { ...base, target, ...report, files };
}

/**
 * Plain-text rendering, shared by the CLI and the agent's tool result.
 */
export function formatReport(report) {
  const lines = [];
  lines.push(`PeerCheck ${report.version} — ${report.input}`);
  lines.push(`Grade ${report.grade}: ${report.verdict}`);
  lines.push(`Findings: ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low, ${report.counts.info} info`);
  const s = report.summary || {};
  if (s.frontMan) lines.push(`Front agent: ${s.frontMan}; agents: ${s.agents.join(", ")}`);
  if (s.externals?.length) lines.push(`Peer networks: ${s.externals.join(", ")}`);
  if (s.mcps?.length) lines.push(`MCP servers: ${s.mcps.join(", ")}`);
  for (const f of report.findings) {
    lines.push(`- [${f.severity.toUpperCase()}] ${f.title}${f.where ? ` (${f.where})` : ""}`);
    if (f.evidence) lines.push(`    evidence: ${f.evidence}`);
    if (f.fix) lines.push(`    fix: ${f.fix}`);
    if (f.spec) lines.push(`    spec: §${f.spec}`);
  }
  return lines.join("\n");
}
