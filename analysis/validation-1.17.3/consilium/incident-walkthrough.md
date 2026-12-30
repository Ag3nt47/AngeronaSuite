# Controlled incident review with Consilium and Angerona

**Decision** — Inspect the active signal in Live Alerts and check collector coverage before considering a response. The operator declined a separate network review. No scan started.

This offline exercise uses a synthetic workstation and five signed events. The [machine-readable receipt](receipt.json) records both requests, the local decisions and the complete aggregate returned to the caller. No live system was assessed.

## What happened

| Step | Observation | Operator interpretation |
| --- | --- | --- |
| 1. Discover | Angerona negotiated MCP `2025-11-25` and advertised five tools. | A tool listing gives no approval to run one. |
| 2. Investigate | The first request used `angerona_read` with `operation=analysis`. A scripted **Yes** on the default-No prompt shared counts. | The verdict was `review_active_signals`, advisory only. |
| 3. Check coverage | The bridge examined five records. One peer report was observe-only. Of four eligible verified records, one was 15 minutes old. | Three records contributed to counts. Coverage was marked incomplete. Preserve the excluded evidence for local review. |
| 4. Review scope | The three labels were one HIGH active signal, one CRITICAL exposure and one HIGH health warning. | A critical posture gap alone does not demonstrate active compromise. The fixture supplies these pairings. The aggregate itself contains two separate count tables. |
| 5. Limit follow-up | A fresh prompt for `angerona_request` with `operation=local_network` received **No**. | Angerona returned a tool error, “Denied by the local administrator”. Only `analysis` reached dispatch. The inert audit callback recorded zero calls. |

The review covers the newest 32 general bus events at most and classifies verified, eligible entries from the last 600 seconds. Neither the priority lane nor stored history is searched. The synthetic message, path and session markers were absent from the JSON-RPC output. No event rows were included in the aggregate.

## Reproduce offline

From the Angerona source root, use its Python environment with PySide6 installed. Supply a local Consilium 0.5.11 checkout and Node.js for the first command. No npm installation or model is needed.

```sh
python -I tools/demo_consilium_incident.py --consilium ../consilium-ai
python -m pytest -q -rs tests/test_demo_consilium_incident.py tests/test_consilium_bridge.py
```

The first command writes the receipt to standard output. The source parser is checked against a pinned SHA-256 digest before Node loads it. To run the same two fixed requests without Consilium or Node, omit `--consilium`. That mode labels itself `contract only`. The regression test compares its output with the recorded frontend run apart from that label.

### Scope of the evidence

- **Executed** — Consilium 0.5.11 [MCP display helpers](https://github.com/Ag3nt47/consilium-ai/blob/fd31d8a4eb9bd1fd9f0103f0ef2708247b7bb7c3/src/mcp.mjs) checked synthetic local-message and closed-box metadata and parsed the request bodies. Angerona 1.17.3 ran its [stdio adapter](../../../src/angerona/core/consilium_mcp.py), request and reply authentication, [Qt prompt and dispatch handlers](../../../src/angerona/gui/consilium_bridge.py), bus signing, verification, classification and aggregate filtering.
- **Simulated** — Two fixed tool boxes stood in for model messages. A Python replay followed the [Consilium Rust client's request format](https://github.com/Ag3nt47/consilium-ai/blob/fd31d8a4eb9bd1fd9f0103f0ef2708247b7bb7c3/src-tauri/src/mcp_client.rs) using in-memory streams. Qt socket callbacks, session setup, eligible account, operator clicks and Scan Center were fixtures. A fresh process created ephemeral keys and an isolated bus without a live mesh. The fixture never listened for connections.
- **Unverified** — No Consilium desktop or Rust backend, council approval persistence, provider, Windows token, real pairing, interprocess pipe, live sensor or remediation was exercised. The display helpers have no authority to approve a call. This exercise uses MCP independently of Consilium’s installation-status module.

The Linux run used Python 3.12.16, PySide6 6.11.1 and Node 24.24.0. The four exercise tests passed. The combined Angerona command produced **50 passed, 10 skipped**. All ten skips were existing real-IPC tests because this runner rejected local AF_UNIX socket creation with `EPERM`. In the Consilium checkout, `node --test tests/mcp.test.mjs tests/angerona-module.test.mjs` passed **15 of 15**. Those independent tests cover the UI helpers and module contract.

## Manual two-application exercise on a supported lab desktop

This is a separate procedure for an operator. It was not run here. Use a disposable Windows lab with synthetic data only, the standard **source** dashboard under an administrator account with UAC enabled, and a local-only chat API member in a private Consilium conversation. Run both applications normally. Keep Auto-run off. If the model, account or requested operation differs, decline and stop.

1. In Angerona, choose **Scan Center → Consilium · Pair council → Start pairing**. Keep the generated secret out of chat, screenshots, reports and version control. Follow [the pairing guide](../../../docs/operator-review.md#pair-consilium) to add only the generated entry under **Settings → Tools and terminal → MCP servers**. Refresh, review the Python and adapter paths, then enable it.
2. Ask the local member, “Request one Angerona aggregate analysis. Use only angerona_read with operation analysis. Summarize the coverage gaps and stop.” Verify the exact box before selecting **Run** in Consilium. Confirm scope again, then choose **Yes** once in Angerona. Read the verdict and gaps. A quiet lab can legitimately return `insufficient_evidence`. The offline fixtures are never injected into the desktop.
3. To test refusal safely, ask for the **same read again**. Choose **Run** only for that read in Consilium, then **No** in Angerona. Expect a tool error and no second aggregate. The offline replay alone uses the inert network-review double. No live scan request is needed. The local prompt expires after 18 seconds and a refusal or timeout imposes a ten-second pause.
4. Choose **Disconnect** in Angerona, then switch off and remove the temporary entry in Consilium. Closing the pairing window only hides the block. Retain only sanitized decisions and counts.
