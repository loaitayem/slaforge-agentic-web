# SLAForge — Cloud & Vendor SLA Breach Auditor

A static, zero-dependency SLA auditor with four cooperating browser agents and a published **Open Agentic Web MVP Profile 0.3** graph. See the supported interoperability and remaining conformance gaps below.

- **Deterministic math, never LLM arithmetic.** Overlapping incidents are merged (an interval union, so concurrent multi-region outages are never double counted), scheduled maintenance is subtracted, uptime is exact to four decimals, the credit bracket and the cents are computed with integer arithmetic, and the filing deadline is a live countdown.
- **Private contract data never leaves the page.** Monthly spend, account ID, billing email and contract notes are `sly_data`. A deny-by-default firewall sits on every agent boundary and every peer call; only `audit_hash` and `credit_tier_pct` may cross.
- **Works with no key.** The full four-agent run executes deterministically in the browser. Optionally paste your own OpenAI-compatible key (for example Mozilla Otari) to drive the same validated graph with a live model.
- **Consent-gated federation.** Review the destination and arguments before contacting a peer. The built-in simulation demonstrates the private-data checks on a hostile peer reply.
- **Versioned claim receipts.** Sealing requires the current `expectedVersion` and explicit confirmation. Edits to audit inputs invalidate the current seal and require a new one. Model-proposed writes also require explicit review.

## Run it

```sh
# any static server works; everything is relative-path, so a subpath is fine
python3 -m http.server 8080        # then open http://localhost:8080/
node --test test/*.test.mjs        # full suite (Node 22+ and Google Chrome for the browser tests)
```

## Publish on GitHub Pages

Push this folder as a repository (the `.nojekyll` marker is included), enable Pages for the `main` branch root, and open `https://<user>.github.io/<repo>/`. All asset, manifest, action-module and bridge paths are `./` relative, and the test suite serves the site under `/slaforge-agentic-web/` in real headless Chrome to prove a project subpath works.

## Architecture

```
 browser tab (static files; optional approved peer calls and BYOK)
 +--------------------------------------------------------------------+
 |  index.html + app.mjs   studio UI (DOM built with textContent only) |
 |        |                                                            |
 |  runtime/oaw-runtime.mjs                                            |
 |   - validates agent-manifest.json and the network graph first       |
 |   - limits: maxDepth / maxInvocations / maxRemoteCalls / timeoutMs  |
 |   - sly_data firewall + egress ledger + outbound private-value scan |
 |        |                                                            |
 |   sla_concierge ---> uptime_calculator ---> website_calculate_*     |
 |        |        \--> policy_verifier   ---> second algorithm check  |
 |        \-----------> peer_federator    ---> consent card -> peer    |
 |        |                                         |                  |
 |  site-actions.js (7 actions, JSON-schema checked)  action bridge    |
 |   get_audit_state  list_sla_templates              (postMessage,    |
 |   calculate_sla_breach  add_incident(expectedVersion) read-only,    |
 |   seal_claim_dossier(expectedVersion + confirm)     no sly_data)    |
 |        |                                                            |
 |  src/sla-engine.mjs  merge / subtract / tiers / cents / deadline    |
 |  src/receipt.mjs     canonical JSON + crypto.subtle SHA-256         |
 +--------------------------------------------------------------------+
        optional: BYOK -> your OpenAI-compatible endpoint (key in RAM)
```

| File | Role |
|---|---|
| `agent-manifest.json` | MVP 0.3 manifest: brand, network, router, closed peer policy, actions, deployment |
| `slaforge_auditor.network.json` | resolved 4-agent graph, JSON-schema tool parameters, `sly_data` allow rules, `max_steps: 12` |
| `links.json` | publisher bindings from named graph references to exact public network URLs |
| `site-actions.js` | five audit actions plus the two public read actions (`website_<name>` tools) |
| `bridge/` | public, read-only action bridge: `get_sla_summary`, `calculate_credit_tier`, `callerOrigins: ["*"]` |
| `runtime/` | validator, firewall, registry, orchestrator, peer federation, BYOK client, bridge transport |
| `src/` | SLA engine, audit store with optimistic concurrency, receipts, deterministic agent behaviours |
| `test/` | unit, property, mutation and real headless Chrome tests |

## The `sly_data` rules

| Key | Where it lives | May cross an agent or site boundary |
|---|---|---|
| `monthly_spend_usd`, `account_id`, `billing_email`, `contract_notes` | browser memory, typed by you | never |
| `credit_usd`, `claim_dossier`, `claim_dossier_md` | written by local actions | never |
| `audit_hash`, `credit_tier_pct` | written by local actions | yes: concierge and its sub-agents |

The validator rejects private keys in graph allowlists, and the runtime filters private context at agent boundaries. Peer calls carry zero `sly_data` fields. The outbound scan checks prompts and action arguments for literal private values and email addresses. Peer replies are size-limited and marked untrusted, with `sly_data` members removed and recognizable instruction patterns flagged.

## Peer networks

Publishers can add a direct peer network URL to a graph's tool list or bind a named tool reference in `links.json`. Put the exact origin in `allowed_peers`. A URL ending in `/agents/reference_auditor` selects `reference_auditor` from the manifest under `/agents/`. After consent, the runtime retrieves the manifest and resolved JSON via CORS without credentials, validates the selected graph and runs its front agent in the caller's browser through the caller's BYOK router. The peer's declared read actions can use its public bridge. A composed peer runs with no access to the caller's private context, audit writes, or further peer links.

The built-in `self/slaforge_bridge` shortcut uses the local public bridge in zero-key mode. Its publisher binding identifies the planned canonical network URL. Deployments at a different address should update that binding before publishing.

## Disclosure and honest limits

- **AI assistance.** The initial implementation received an adversarial audit from a second model family. This revision was checked against that audit's suite and the builder suite in local Chrome. Zero-key mode is deterministic. BYOK mode uses the router and model you choose.
- **Illustrative SLA tiers.** The built-in templates (Cloud Compute 99.95%, Managed Database 99.9%, Enterprise SaaS 99.9%) are plausible public-style brackets, not any vendor's actual terms. Edit the brackets to match your contract. This is not legal or financial advice.
- **Uptime convention.** Uptime is rounded half up to four decimals and the tier is decided on that rounded value, so the figure on screen is always the figure used. A 30-day month has 43,200 minutes, so 0.0001% is about 2.6 seconds.
- **Profile scope.** The runtime implements a subset of the profile. BYOK uses non-streaming chat completions, the runtime has no baseline MCP client, and the static site has no public MCP facade. Reference-runtime execution, live hosted CORS, and live inference provider behavior remain unverified. [Published MVP Profile 0.3, §§3 and 6](https://raw.githubusercontent.com/cognizant-ai-labs/agentic-web/main/docs/worldwide_agentic_web_mvp_spec.md)
- **Local filing downloads.** JSON and Markdown can contain private claim fields. The studio holds its data in tab memory, and downloaded files stay on your device until you move or share them.
- **Receipt meaning.** The unsigned SHA-256 digest checks whether the canonical JSON payload matches the recorded digest. Anyone able to replace both can create a new matching pair. For independent evidence of later alteration, retain the original digest in a trusted record. The receipt carries no signature, trusted timestamp or proof of entitlement.

## License

MIT. See `LICENSE`.
