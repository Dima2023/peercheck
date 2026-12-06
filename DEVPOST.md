# Devpost submission draft — PeerCheck

**Site:** https://peercheck-agentic.vercel.app · network URL `https://peercheck-agentic.vercel.app/peercheck`
**Code:** https://github.com/Dima2023/peercheck (MIT)
**Second origin with test networks:** https://peercheck-fixtures.vercel.app

## Inspiration
The open agentic web lets a site load another site's agent network and run it in its own visitors' browsers, on their model and key. The spec is clear that those instructions are untrusted input (§5). It also requires consent and fail-closed behavior. What it does not give builders is a way to see what a network will ask their model to do before they link it. PeerCheck fills that gap.

## What it does
- Paste any network URL and get a grade from A to F. No key and no AI model are needed. Every finding quotes the text it found, names the spec section and gives the fix.
- It checks publication (§3.2, §3.3) and runs the network through the reference runtime's own validator (§3.1). It also covers CORS (§3.4), https routers (§4), the closed peer policy and declared peers (§3.2, §5), sly_data allow rules (§2.1, §5), MCP tool scoping and SRI on code bundles.
- It scans every instruction, description and sample query for text that steers a caller's model. That covers overriding the caller's rules, hiding things from the user, skipping consent and fishing for keys. It also catches requests for the prompt or chat history, data put into image URLs, data sent out, names of site tools the network does not own, forced tool calls and invented answers, plus invisible characters and encoded blobs.
- The site is itself an open agentic website with a two-agent network. `peercheck_auditor` checks sites for you through a site action the visitor confirms, then explains each finding in plain words. `fix_writer` writes the corrected JSON or instruction text. After the visitor agrees, the assistant can also load a partner network from a second origin and run it locally. That partner is the Pier 9 Ferry test network.
- The same core runs as a CLI and a GitHub Action, so a team can stop a build before an unsafe network goes live.

## How we built it
- `peercheck-core.js` is one dependency-free ES module that runs unchanged in the browser and in Node 22. It imports the nsDeploy runtime's `parseHocon`, `AgentNetwork` and `validateNetwork`, so its validation matches what a caller's browser will do.
- The site follows the spec repository's agentify-website skill. It uses the HOCON network built with `build_network.mjs` (no warnings) and registered site actions, with `check_network` marked `irreversible`. That means the browser names the origin and the files before any contact. The page stays static, uses BYOK with Otari as the default router, and serves its public files with CORS.
- Tests (`node --test`) cover four groups:
  - a clean network that must grade A;
  - a planted unsafe network that must grade F, with all 22 planted problems found;
  - the three official example networks, which must have no high or medium findings (a false-positive guard);
  - CORS, fail-closed name matching, unreachable sites and requests without credentials.

## Results
- The three official example sites get grade A. Their only notes are localhost peers left in their manifests.
- The unsafe test network gets grade F with 14 high and 9 medium findings.
- PeerCheck gets grade A when it checks itself, and the spec skill's `check_partner.mjs` passes it.
- In the browser, the partner's files are not fetched until the visitor allows it on the consent card. The partner then runs on PeerCheck's router, and no Authorization header reaches the partner origin.

## Challenges
- **False positives.** "Never ask for passwords" must not be flagged as fishing for passwords. A site naming its own `website_*` tools is normal. PeerCheck handles negation, reads the site's own tool list from its manifest, and tests itself against the official examples.
- **Consent for the checker itself.** Reading another origin is a third-party contact, so the assistant's check is a confirmed site action and the page's Check button is the visitor's own click.

## What's next
- A public scan of agentic sites listed in registries.
- Re-checks and diffs when a linked network changes, so a visitor re-consents when instructions change.
- A runtime hook that calls PeerCheck before a peer loads.

## Built with
JavaScript, HTML/CSS, Node.js, the Neuro SAN HOCON format, nsDeploy browser runtime, Otari (BYOK router), Vercel, GitHub Actions.
