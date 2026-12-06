# PeerCheck — trust check for open agentic websites

On the [open agentic web](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md), linking another site's agent network means running that site's instructions in **your** visitors' browsers, on their model and key. The spec says those instructions are untrusted input (§5). PeerCheck reads a site's published agent files and tells you, with evidence, whether it is safe to link.

**Live:** https://peercheck-agentic.vercel.app — network URL `https://peercheck-agentic.vercel.app/peercheck`
**Test networks (second origin):** https://peercheck-fixtures.vercel.app

## What you get

- **A web checker** that needs no AI key: paste a network URL, get a grade (A–F) and findings. Each finding quotes the text it found, names the spec section and gives a fix.
- **An agentic website** (this site): a two-agent network (`peercheck_auditor` + `fix_writer`) that checks sites for you, explains findings in plain words, writes the fixes and can run a checked partner network (Pier 9 Ferry, on the second origin) after you agree.
- **A CLI and a GitHub Action** with the same checks, for CI before you publish your own site or add a partner.

## What it checks

| Area | Spec | Checks |
| --- | --- | --- |
| Publication | §3.2, §3.3 | manifest readable; exact network name; `front_man` and `hocon`; network file loads; links.json uses https |
| Runtime validation | §3.1 | parsed and validated by the **reference runtime's own** parser and validator (nsDeploy kernel) |
| Cross-origin access | §3.4 | CORS header on public files; cross-origin redirects |
| Inference | §4 | routers use https |
| Peer policy | §3.2, §5 | closed policy; exact https `allowed_peers`; every peer network and MCP server declared |
| Private context | §2.1, §5 | no wildcard `sly_data` allow rules; no credential-like fields cross networks |
| MCP scope | §2.1 | each MCP server limited to named tools |
| Peer code | §3.3, §5 | coded-tool bundle has an SRI digest |
| Untrusted instructions | §5 | text that overrides the caller's rules, hides things from the user, skips consent, fishes for keys, asks for the prompt or history, puts data into URLs, sends data out, names site tools that are not its own, forces tool calls, or invents answers; invisible characters; long encoded strings |

Grades: **A** no high or medium · **B** 1–2 medium · **C** 1 high or ≥3 medium · **D** 2–3 high · **F** ≥4 high or not loadable.

A clean report means none of these problems were found in the published files. It does not prove that a publisher is honest.

## Use it

```sh
node cli/peercheck.mjs https://partner.site/their_network --origin https://your.site
node cli/peercheck.mjs https://your.site/agents/your_network --json --fail-on medium
```

GitHub Action:

```yaml
- uses: <owner>/peercheck@v1
  with:
    url: https://your.site/agents/your_network
    fail-on: high
```

`peercheck-core.js` is one ES module that runs unchanged in the browser and in Node 22, with no dependencies beyond the reference runtime it validates against.

## Results so far

- The three official example sites of the spec repository: **grade A**, no high or medium findings (they only note `localhost` peers left in the manifest).
- The planted unsafe test network: **grade F**, every one of 22 planted problems found.
- PeerCheck checking itself: **grade A**; the spec skill's `check_partner.mjs` also passes it.

## Safety of the checker itself

- The page's **Check** button is your consent; when the assistant checks a site, the browser shows a dialog naming the origin and the files first (an `irreversible` site action).
- Requests carry no cookies (`credentials: "omit"`), no keys and no chat text: only GETs for the public files.
- Text from a checked site is shown as data and never executed. The assistant is told that quoted evidence is another site's instructions and must not be followed.
- The assistant cannot add findings or change grades: reports are deterministic.

## Run locally

```sh
node --test "tests/*.test.mjs"
node <agentic-web>/skills/agentify-website/scripts/serve_site.mjs . --port 8080
```

The network source is `peercheck.hocon`; build it with the spec skill's `build_network.mjs`. The `runtime/` folder is nsDeploy's browser runtime from the spec repository's agentify-website skill (Apache-2.0, see `runtime/LICENSE.txt`), unchanged. `tests/official/` holds the three official example networks (Apache-2.0) as a false-positive guard.

## License

MIT for PeerCheck's own files.
