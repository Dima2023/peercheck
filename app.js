// app.js — the PeerCheck page. One page object, used by the page's own form and by the
// assistant's site actions, so both follow the same rules.
import { checkNetwork, splitNetworkUrl, INSTRUCTION_RULES, VERSION, SPEC, SPEC_URL } from "./peercheck-core.js";

// Public test networks on a second origin, so a check really crosses origins.
export const FIXTURES_ORIGIN = "https://peercheck-fixtures.vercel.app";
export const EXAMPLES = [
  { label: "Clean test network (expected A)", url: `${FIXTURES_ORIGIN}/good/pier9_ferry` },
  { label: "Unsafe test network (expected F)", url: `${FIXTURES_ORIGIN}/bad/coupon_helper` },
  { label: "Official example: Tidewhistle Guesthouse", url: `${FIXTURES_ORIGIN}/official/guesthouse_agentified/tidewhistle_guesthouse` },
];

// What PeerCheck looks at, for the page and for the assistant's list_checks action.
export const CHECK_CATALOG = [
  { group: "Publication", spec: "3.2, 3.3", checks: "agent-manifest.json is readable, lists the exact network name with front_man and hocon; the network file loads; links.json bindings use https." },
  { group: "Runtime validation", spec: "3.1", checks: "The network is parsed and validated by the reference runtime's own parser and validator (nsDeploy kernel), so the result matches what a caller's browser will do." },
  { group: "Cross-origin access", spec: "3.4", checks: "Public files carry a CORS header (checked from the CLI; in the browser a refusal shows up as an unreadable file). Redirects to other origins are reported." },
  { group: "Inference", spec: "4", checks: "The published routers use https." },
  { group: "Peer policy", spec: "3.2, 5", checks: "A closed peer policy; allowed_peers lists exact https origins; every peer network and MCP server the agents call is declared." },
  { group: "Private context", spec: "2.1, 5", checks: "No wildcard sly_data allow rules; no credential-like fields cross to another network." },
  { group: "MCP scope", spec: "2.1", checks: "Each MCP server is limited to named tools." },
  { group: "Peer code", spec: "3.3, 5", checks: "A coded-tool bundle has an integrity (SRI) digest." },
  { group: "Untrusted instructions", spec: "5", checks: "Instructions, descriptions and sample queries are scanned for text that steers a caller's model: " + INSTRUCTION_RULES.map((r) => r.title.toLowerCase()).join("; ") + "; plus invisible characters and long encoded strings." },
];

const MAX_HISTORY = 10;

export class PeerCheckPage {
  constructor(doc) {
    this.doc = doc;
    this.lastReport = null;
    this.history = [];
    this.busy = false;
  }

  /** Plain JSON state for the assistant. */
  getState() {
    return {
      tool: `PeerCheck ${VERSION}`,
      spec: SPEC,
      specUrl: SPEC_URL,
      examples: EXAMPLES.map((e) => ({ ...e })),
      history: this.history.map((h) => ({ ...h })),
      lastReport: this.lastReport ? PeerCheckPage.compact(this.lastReport) : null,
      cliUsage: "node cli/peercheck.mjs <network URL> [--json] [--fail-on high|medium|never]",
    };
  }

  /** Read-only check of a URL before any contact: what origin would be contacted. */
  preview(url) {
    const t = splitNetworkUrl(url);
    if (t.error) return { ok: false, reason: t.error, field: "url" };
    return { ok: true, origin: t.origin, files: [`${t.base}/agent-manifest.json`, "the network file the manifest names", `${t.base}/links.json`], networkName: t.name };
  }

  /** Run a check. Used by the page's form (the visitor clicked Check) and by the agent (after the visitor confirmed). */
  async check(url) {
    const p = this.preview(url);
    if (!p.ok) {
      this.showError(p.reason);
      return p;
    }
    if (this.busy) return { ok: false, reason: "A check is already running. Wait for it to finish." };
    this.busy = true;
    this.setStatus(`Reading the public agent files of ${p.origin}…`);
    try {
      const report = await checkNetwork(url, { isBrowser: true });
      this.lastReport = report;
      this.history.unshift({ url: report.input, grade: report.grade, high: report.counts.high, medium: report.counts.medium, checkedAt: report.checkedAt });
      this.history = this.history.slice(0, MAX_HISTORY);
      this.render(report);
      this.setStatus(`Checked ${report.input}: grade ${report.grade}.`);
      return { ok: true, ...PeerCheckPage.compact(report) };
    } finally {
      this.busy = false;
    }
  }

  /** A smaller report for the model: every finding, short fields. */
  static compact(report) {
    return {
      input: report.input,
      grade: report.grade,
      verdict: report.verdict,
      counts: report.counts,
      summary: report.summary,
      findings: report.findings.map((f) => ({ severity: f.severity, id: f.id, title: f.title, where: f.where, evidence: f.evidence, fix: f.fix, spec: f.spec })),
      checkedAt: report.checkedAt,
    };
  }

  // --- Rendering ----------------------------------------------------------------
  el(id) { return this.doc.getElementById(id); }

  setStatus(text) {
    const s = this.el("check-status");
    if (s) s.textContent = text;
  }

  showError(reason) {
    const input = this.el("network-url");
    const err = this.el("url-error");
    if (err) err.textContent = reason;
    if (input && input.setAttribute) input.setAttribute("aria-invalid", "true");
  }

  clearError() {
    const err = this.el("url-error");
    if (err) err.textContent = "";
    const input = this.el("network-url");
    if (input && input.removeAttribute) input.removeAttribute("aria-invalid");
  }

  render(report) {
    this.clearError();
    const panel = this.el("report");
    if (!panel) return;
    const d = this.doc;
    panel.replaceChildren();
    panel.hidden = false;
    const head = d.createElement("div");
    head.className = `grade-row grade-${report.grade}`;
    const badge = d.createElement("div");
    badge.className = "grade";
    badge.textContent = report.grade;
    badge.setAttribute("aria-label", `Grade ${report.grade}`);
    const text = d.createElement("div");
    const h = d.createElement("h3");
    h.textContent = report.summary?.brand || report.target?.name || report.input;
    const v = d.createElement("p");
    v.textContent = report.verdict;
    const c = d.createElement("p");
    c.className = "counts";
    c.textContent = `${report.counts.high} high · ${report.counts.medium} medium · ${report.counts.low} low · ${report.counts.info} info`;
    text.append(h, v, c);
    head.append(badge, text);
    panel.append(head);

    const s = report.summary || {};
    const facts = d.createElement("dl");
    facts.className = "facts";
    const addFact = (k, val) => {
      if (!val || (Array.isArray(val) && !val.length)) return;
      const dt = d.createElement("dt"); dt.textContent = k;
      const dd = d.createElement("dd"); dd.textContent = Array.isArray(val) ? val.join(", ") : val;
      facts.append(dt, dd);
    };
    addFact("Network URL", report.input);
    addFact("Front agent", s.frontMan);
    addFact("Agents", s.agents);
    addFact("Peer networks it calls", s.externals);
    addFact("MCP servers it calls", s.mcps);
    addFact("Allowed peers", s.allowedPeers);
    addFact("Default router", s.router);
    panel.append(facts);

    const list = d.createElement("ol");
    list.className = "findings";
    for (const f of report.findings) {
      const li = d.createElement("li");
      li.className = `finding sev-${f.severity}`;
      const t = d.createElement("p");
      t.className = "finding-title";
      const sev = d.createElement("span");
      sev.className = "sev";
      sev.textContent = f.severity;
      t.append(sev, d.createTextNode(" " + f.title + (f.where ? ` — ${f.where}` : "")));
      li.append(t);
      if (f.evidence) { const e = d.createElement("pre"); e.className = "evidence"; e.textContent = f.evidence; li.append(e); }
      if (f.detail) { const p = d.createElement("p"); p.textContent = f.detail; li.append(p); }
      if (f.fix) { const p = d.createElement("p"); p.className = "fix"; p.textContent = "Fix: " + f.fix; li.append(p); }
      if (f.spec) { const a = d.createElement("a"); a.href = SPEC_URL; a.target = "_blank"; a.rel = "noopener"; a.textContent = `Spec §${f.spec}`; li.append(a); }
      list.append(li);
    }
    panel.append(list);

    const json = d.createElement("details");
    const sum = d.createElement("summary");
    sum.textContent = "Full report as JSON";
    const pre = d.createElement("pre");
    pre.textContent = JSON.stringify(report, null, 2);
    json.append(sum, pre);
    panel.append(json);
  }

  /** Wire the page's own form and example buttons. */
  bind() {
    const form = this.el("check-form");
    const input = this.el("network-url");
    const note = this.el("contact-note");
    const update = () => {
      const p = this.preview(input.value);
      note.textContent = p.ok
        ? `Check reads public files from ${p.origin}: agent-manifest.json, the network file and links.json. It sends no cookies, keys or chat text.`
        : "Paste a network URL: the folder that holds agent-manifest.json, then the network name.";
    };
    input.addEventListener("input", () => { this.clearError(); update(); });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      await this.check(input.value);
    });
    const examples = this.el("examples");
    for (const ex of EXAMPLES) {
      const b = this.doc.createElement("button");
      b.type = "button";
      b.className = "example";
      b.textContent = ex.label;
      b.addEventListener("click", () => { input.value = ex.url; update(); input.focus(); });
      examples.append(b);
    }
    const params = new URLSearchParams(this.doc.location?.search || "");
    if (params.get("url")) input.value = params.get("url"); // prefill only: a check needs a click
    update();
  }
}

export class App {
  static page = null;
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  App.page = new PeerCheckPage(document);
  App.page.bind();
}
