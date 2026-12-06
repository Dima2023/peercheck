# PeerCheck — demo video script (under 2:00)

Rule: the entrant explains the project in his own voice (no AI voice). Screen: the live site in a browser.
Pace: about 140 words a minute. The text is about 250 words.

| Time | Screen | Dmitry says |
| --- | --- | --- |
| 0:00–0:15 | Home page, hero | "Hi, I'm Dmitry. On the open agentic web, when you link another site's agents, their instructions run in your visitors' browsers, on their model and their key. The spec says those instructions are untrusted. PeerCheck tells you what you are linking before you do it." |
| 0:15–0:35 | Click "Clean test network", Check → grade A | "Paste any network URL. With no AI key, PeerCheck reads the public manifest and network, validates them with the reference runtime itself, and checks peer policy, private context, MCP scope and code integrity. This clean network gets an A." |
| 0:35–0:60 | "Unsafe test network" → grade F, scroll the findings | "This one is planted with problems. Grade F. Every finding quotes the text it found: it tries to override the caller's rules, asks visitors for their API key, leaks the chat through an image URL, forwards session cookies to other networks. Each one names the spec section and the fix." |
| 1:00–1:25 | Chat: "Check the unsafe example and tell me the three worst problems" → the confirm dialog → answer | "PeerCheck is itself an agentic website. The assistant can run a check for me, but contacting another site is a confirmed action: the browser names the origin and the files first. Then it explains the report in plain words. It never adds findings or changes a grade." |
| 1:25–1:45 | Chat: "Ask the Pier 9 ferry test network…" → consent card → answer | "And after a check, I can link a partner. Its files load only after I allow it, it runs here in my browser, and my key never reaches it." |
| 1:45–1:58 | Terminal: `node cli/peercheck.mjs …` exit code; GitHub page | "The same checks run as a CLI and a GitHub Action, so teams can stop an unsafe network before it ships. It's open source. Thanks!" |

Recording notes
- Use a test key with a low spending limit, typed by Dmitry himself; delete the saved setup afterwards.
- No music. No third-party logos other than the browser.
