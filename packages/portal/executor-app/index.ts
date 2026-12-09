import {
  mutation,
  query,
  defineApp,
  defineProvider,
  object,
  string,
  router,
  secrets,
  plain,
  json,
  decodeJson,
  type MutationContext,
  type QueryContext,
} from "apps";
import { always } from "apps/operations/approval";

// Portals authentication backend. Issues per-machine Cloudflare Tunnel
// credentials for the portal CLI, so a preview can run on any machine with
// internet access and no reverse proxy or dashboard access on that machine.
// The Cloudflare account is an app-scope account linked through Executor's
// secure connect form; tokens never travel through chat or tool arguments.

const cloudflare = defineProvider({
  name: "Cloudflare Portals",
  hosts: ["api.cloudflare.com"],
  auth: {
    apiKey: secrets({
      label: "API token",
      fields: object({
        token: string({
          title: "API token",
          description:
            "Cloudflare API token with Account: Cloudflare Tunnel:Edit and Zone:DNS:Edit for the preview zone. https://dash.cloudflare.com/profile/api-tokens",
        }),
        accountId: plain(
          string({
            title: "Account ID",
            description:
              "32-hex Cloudflare account ID from the dashboard overview page.",
          }),
        ),
        zoneId: plain(
          string({
            title: "Zone ID",
            description: "Zone ID of the domain that owns the preview subdomain.",
          }),
        ),
      }),
    }),
  },
  async health({ account, fetch, signal }) {
    const response = await fetch(
      "https://api.cloudflare.com/client/v4/user/tokens/verify",
      {
        signal,
        headers: { Authorization: `Bearer ${account.fields.token}` },
      },
    );
    if (!response.ok && response.status === 401)
      throw new Error(
        "Cloudflare rejected this API token. Create a fresh one and link again.",
      );
    return {};
  },
});

const requirements = { app: { accounts: { cloudflare } } };
type MutationCtx = MutationContext<typeof requirements>;
type QueryCtx = QueryContext<typeof requirements>;

const CFApiResult = object({ success: json(), result: json(), errors: json() });

async function cfApi(
  ctx: MutationCtx | QueryCtx,
  path: string,
  token: string,
  init?: { method?: string; body?: unknown },
) {
  const response = await ctx.fetch(
    `https://api.cloudflare.com/client/v4${path}`,
    {
      method: init?.method ?? "GET",
      signal: ctx.signal,
      headers: {
        Authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: init?.body === undefined ? undefined : JSON.stringify(init.body),
    },
  );
  const decoded = await decodeJson(response, CFApiResult);
  if (decoded.success !== true)
    throw new Error(`Cloudflare API failed: ${JSON.stringify(decoded.errors)}`);
  return decoded.result;
}

const machinePattern = /^[a-z0-9][a-z0-9-]{0,19}$/;
const domainPattern = /^[a-z0-9.-]+$/;

const provision = mutation(
  {
    description:
      "Provision a portal endpoint for one machine: creates a Cloudflare tunnel, remote ingress, wildcard DNS, and returns the tunnel token the portal daemon runs with.",
    input: object({ machine: string(), domain: string() }),
    approval: always(),
  },
  async (ctx: MutationCtx, { machine, domain }) => {
    if (!machinePattern.test(machine))
      throw new Error(
        "Machine name must be lowercase letters, digits and dashes (max 20).",
      );
    if (!domainPattern.test(domain))
      throw new Error(
        "Valid base domain required, e.g. preview.example.com",
      );
    const { token, accountId, zoneId } = ctx.app.accounts.cloudflare.fields;
    const portalDomain = `${machine}.${domain}`;
    const tunnel = await cfApi(
      ctx,
      `/accounts/${accountId}/cfd_tunnel`,
      token,
      { method: "POST", body: { name: `portal-${machine}`, config_src: "cloudflare" } },
    );
    const tunnelId = String((tunnel as { id: unknown }).id);
    try {
      await cfApi(
        ctx,
        `/accounts/${accountId}/cfd_tunnel/${tunnelId}/configurations`,
        token,
        {
          method: "PUT",
          body: {
            config: {
              ingress: [
                { hostname: `login.${portalDomain}`, service: `http://127.0.0.1:8787` },
                { hostname: `*.${portalDomain}`, service: `http://127.0.0.1:8787` },
                { service: "http_status:404" },
              ],
            },
          },
        },
      );
      const tokenBlob = await cfApi(
        ctx,
        `/accounts/${accountId}/cfd_tunnel/${tunnelId}/token`,
        token,
      );
      const dnsIds: string[] = [];
      for (const name of [`*.${portalDomain}`, `login.${portalDomain}`]) {
        const record = (await cfApi(ctx, `/zones/${zoneId}/dns_records`, token, {
          method: "POST",
          body: {
            type: "CNAME",
            name,
            content: `${tunnelId}.cfargotunnel.com`,
            proxied: true,
            comment: "agent-tools portal",
          },
        })) as { id: string };
        dnsIds.push(record.id);
      }
      const row = ctx.sql
        .exec(
          `INSERT INTO machines (machine, portal_domain, tunnel_id, dns_ids, created_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT (machine) DO UPDATE SET tunnel_id = excluded.tunnel_id,
             dns_ids = excluded.dns_ids, portal_domain = excluded.portal_domain,
             revoked_at = NULL
           RETURNING id`,
          machine,
          portalDomain,
          tunnelId,
          JSON.stringify(dnsIds),
          Date.now(),
        )
        .one() as { id: string };
      return {
        machine,
        portalDomain,
        loginHost: `login.${portalDomain}`,
        tunnelId,
        token: typeof tokenBlob === "string" ? tokenBlob : JSON.stringify(tokenBlob),
        dnsIds,
        rowId: row.id,
      };
    } catch (error) {
      // Roll back the created tunnel so a failed provision leaves no stray tunnel.
      await cfApi(ctx, `/accounts/${accountId}/cfd_tunnel/${tunnelId}`, token, {
        method: "DELETE",
      }).catch(() => undefined);
      throw error;
    }
  },
);

const revoke = mutation(
  {
    description: "Delete a machine's tunnel and DNS records and mark it revoked.",
    input: object({ machine: string() }),
    approval: always(),
  },
  async (ctx: MutationCtx, { machine }) => {
    const { token, accountId, zoneId } = ctx.app.accounts.cloudflare.fields;
    const row = ctx.sql
      .exec(
        "SELECT id, tunnel_id, dns_ids FROM machines WHERE machine = ? AND revoked_at IS NULL",
        machine,
      )
      .one() as { id: string; tunnel_id: string; dns_ids: string };
    if (!row) throw new Error(`No active provision for machine "${machine}".`);
    for (const dnsId of JSON.parse(row.dns_ids) as string[]) {
      await cfApi(ctx, `/zones/${zoneId}/dns_records/${dnsId}`, token, { method: "DELETE" }).catch(() => undefined);
    }
    await cfApi(ctx, `/accounts/${accountId}/cfd_tunnel/${row.tunnel_id}/connections`, token, {
      method: "DELETE",
    }).catch(() => undefined);
    await cfApi(ctx, `/accounts/${accountId}/cfd_tunnel/${row.tunnel_id}`, token, {
      method: "DELETE",
    }).catch(() => undefined);
    ctx.sql.exec(
      "UPDATE machines SET revoked_at = ? WHERE id = ?",
      Date.now(),
      String(row.id),
    );
    return { revoked: machine };
  },
);

const list = query(
  { description: "List provisioned portal machines (no secrets).", input: object({}) },
  async (ctx: QueryCtx) =>
    ctx.sql
      .exec(
        "SELECT machine, portal_domain, tunnel_id, created_at, revoked_at FROM machines ORDER BY created_at DESC LIMIT 100",
      )
      .toArray() as Array<{
      machine: string;
      portal_domain: string;
      tunnel_id: string;
      created_at: number;
      revoked_at: number | null;
    }>,
);

export default defineApp(requirements, {
  tools: router({
    machines: router(
      {
        provision,
        revoke,
        list,
      },
      {
        title: "Portal machines",
        description:
          "Provision per-machine Cloudflare Tunnel credentials for the portal CLI. Provisioning and revoking always require the owner's approval.",
      },
    ),
  }),
});
