// Registers PeerCheck's operations with the agent runtime. agent-manifest.json loads this
// module through "actions.module"; the names in "actions.agentTools" become website_* tools.
import { App, CHECK_CATALOG } from "./app.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.stateAction());
    actions.register(SiteActions.catalogAction());
    actions.register(SiteActions.checkAction());
  }

  static stateAction() {
    return {
      name: "get_peercheck_state",
      description: "Read this page: the latest report shown (grade, verdict, every finding with evidence, fix and spec section), the checks run in this visit, the example network URLs and the CLI usage. Call it before answering about a report or the examples, and again in each turn that needs it: the visitor can also check networks with the page's own form.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.getState(),
    };
  }

  static catalogAction() {
    return {
      name: "list_checks",
      description: "Read what PeerCheck checks and which section of the open agentic web spec each check comes from. Call it when the visitor asks what is checked, how grades work or why something counts as a problem.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => ({
        checks: CHECK_CATALOG,
        grades: {
          A: "no high or medium findings",
          B: "1-2 medium findings, no high",
          C: "1 high finding, or 3 or more medium",
          D: "2-3 high findings",
          F: "4 or more high findings, or the network cannot be loaded",
        },
        limits: "Findings are deterministic pattern and policy checks with quoted evidence. A clean report is not proof that a publisher is trustworthy; it means none of these problems were found in the published files.",
      }),
    };
  }

  static checkAction() {
    return {
      name: "check_network",
      description: "Check one published agent network URL: reads its public agent-manifest.json, network file and links.json from that site, validates the network with the reference runtime and returns the full report, which the page also shows. Call it only when the visitor gives or picks a URL to check. It contacts the site's origin, so the browser asks the visitor first. Never send cookies, keys or chat text: the URL is the only argument. Returns ok false with a reason for a URL that is not a network URL.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: { type: "string", minLength: 10, maxLength: 500, description: "The network URL from the visitor or from the examples in website_get_peercheck_state: the folder that holds agent-manifest.json, then the network name, such as https://site.example/agents/my_network." },
        },
      },
      execute: (args) => App.page.check(args.url),
    };
  }
}

export const registerActions = SiteActions.registerActions;
