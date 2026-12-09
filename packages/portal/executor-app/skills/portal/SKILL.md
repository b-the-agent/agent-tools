---
name: portal
description: Give any machine with internet access PIN-protected web previews (agent-tools portal) by provisioning its tunnel credentials through this app.
---

# Portal provisioning for agents

The `portal` CLI (lordbagel42/agent-tools, packages/portal) serves PIN-protected,
thread-owned web previews. This app issues per-machine Cloudflare Tunnel
credentials so a preview works on any computer with internet access — no reverse
proxy, no port forwarding, no dashboard access on that machine.

## When to use

The user wants a public, PIN-protected preview URL for a dev server running on
their machine. Confirm ownership of the machine before provisioning.

## Flow

1. Check prerequisites on the machine: Node.js 22.12+, the `portal` CLI
   (`npm i -g @agent-tools/portal` or the tools installer), and `cloudflared`
   on PATH. Never download binaries yourself.
2. Call `machines.provision` with a short machine label (for example the
   hostname). This tool always asks your owner for approval. It returns
   `portalDomain`, `loginHost`, `tunnelId` and the tunnel `token`.
3. Write the token to a private file (0600), for example
   `~/.cloudflared/portal.token`. It is a credential: never echo it, log it, or
   commit it.
4. Initialize portal, replacing the domain with the returned one:

   ```sh
   portal init --domain <portalDomain> --workspace /absolute/workspace \
     --tunnel-mode token --tunnel-token-file <tokenFile> --pin-stdin
   ```

   If a config already exists, only the tunnel block is new: edit config.json
   (0600) to add the `tunnel` block instead of re-running init.
5. Start `portal-server` under the user's supervisor of choice, then
   `portal start` (or `portal expose --port`) to publish a preview.
6. Share the `https://p-….<portalDomain>` URL and the PIN separately.

## Cleanup

When the machine no longer needs previews, call `machines.revoke` (approved) —
it deletes the tunnel and DNS records and marks the machine revoked.

## Boundaries

- Provisioning and revoking always require owner approval; never chain them
  into an unattended loop.
- The token grants preview serving on that machine's wildcard only. Treat it
  like a credential; revoke (rotate) if it leaks.
- The preview daemon is not a sandbox; only run commands the user trusts.
