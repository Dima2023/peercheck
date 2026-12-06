# PeerCheck — gates (Open Agentic Web Challenge, deadline 2027-01-11 16:00 UTC)

[x] G1 core: `peercheck-core.js` runs in browser and Node; uses runtime's own parser/validator.
  CHECK: node --test "tests/*.test.mjs"   EXPECT: exit 0, fail 0
[x] G2 fixtures: good fixture => grade A, no high findings; bad fixture => >=5 distinct high findings incl. injection, http peer, sly_data key forward, coded tool w/o SRI.
  CHECK: node --test tests/core.test.mjs  EXPECT: pass
[x] G3 network builds with the skill's build script (no errors).
  CHECK: node $SKILL/scripts/build_network.mjs peercheck.hocon --manifest agent-manifest.json --check  EXPECT: exit 0
[x] G4 CLI: `node cli/peercheck.mjs <url>` prints report, exit code 1 on high findings.
[x] G5 hosted over HTTPS (Vercel): manifest + network JSON public with CORS; fixtures on a 2nd origin.
  CHECK: curl -sI <url>/agent-manifest.json | grep -i access-control-allow-origin
[x] G6 check_network asks consent (irreversible dialog) before contacting third-party origin; page form also asks.
[x] G7 check runs with no LLM key (page button) — judges can try without a key.
[x] G8 (live) PeerCheck validates itself via its own URL (passes the official check_partner.mjs).
[~] G9 (README+DEVPOST.md+screens done; final screens with real model pending) README + Devpost text + screenshots.
G10 video < 2 min, Dmitry narrates himself (rule: not AI-generated) — OWNER.
G11 submission on Devpost — only after owner's «да».
