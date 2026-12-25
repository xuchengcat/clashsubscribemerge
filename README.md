# ZeroTier dynamic Hosts subscription for Clash Meta

This service returns a complete Mihomo/Clash YAML subscription. For every subscription request it fetches your existing Clash/Mihomo YAML subscription, queries one ZeroTier member, and maps every domain in `config/domains.txt` to that member's current IP address under `hosts`.

The ZeroTier API token stays in Render environment variables and is never included in the returned subscription.

## Deploy on Render

1. Create a new **Web Service** from this Git repository. Render detects `render.yaml`.
2. Set these secret environment variables in the Render dashboard:

   - `ZEROTIER_API_TOKEN`: a newly generated ZeroTier API token.
   - `ZEROTIER_NETWORK_ID`: the ZeroTier network ID.
   - `ZEROTIER_MEMBER_ID`: the target member ID.
   - `ZEROTIER_IP_VERSION`: `auto` (default, IPv6 then IPv4), `4`, or `6`.
   - `UPSTREAM_SUBSCRIPTION_URL`: the base provider URL without `flag` or `sr` parameters. The service adds the required format parameters.
   - `UPSTREAM_USER_AGENT`: `ClashMetaForAndroid/2.11.24` (the default). This requests the same profile format as the Android app.
   - `SHADOWROCKET_UPSTREAM_USER_AGENT`: `Shadowrocket/2.2.68` (the default).
   - `SUBSCRIPTION_TOKEN`: a random URL-safe secret at least 32 characters long.

3. Deploy. Confirm `https://<service>.onrender.com/healthz` returns `{"status":"ok"}`.
4. Add this URL as a Clash Meta profile subscription:

   ```text
   https://<service>.onrender.com/s/<SUBSCRIPTION_TOKEN>
   ```

5. Enable periodic profile updates in Clash Meta (six hours is a sensible starting interval).

`render.yaml` uses Render's Free plan for initial testing. Change `plan: free` to your preferred paid plan before relying on scheduled updates; free web services can sleep after inactivity.

## Configure the returned Clash profile

Set `UPSTREAM_SUBSCRIPTION_URL` to preserve your existing nodes, proxy groups, rules, and DNS settings. Entries for domains in `config/domains.txt` are replaced with the current ZeroTier member address. Direct-routing rules for these domains are prepended to both Clash and Shadowrocket profiles, before upstream rules. `ZEROTIER_IP_VERSION=auto` prefers IPv6 and falls back to IPv4; set it to `4` or `6` to require a specific address family. The service accepts an IP-formatted `physicalAddress` (as returned by your controller) as well as standard ZeroTier assignment fields.

If no upstream URL is set, the service instead returns `config/base.yaml`. This fallback is useful for development, but its committed example is direct-only and is not a replacement for a normal node subscription.

For Clash, the service adds `flag=clash` and expects Clash/Mihomo YAML. For
Shadowrocket, it adds `flag=shadowrocket&sr=conf`, decodes the provider's native
node subscription, and combines those nodes with groups and rules from the Clash
response.

The service also forwards the upstream `Subscription-Userinfo`,
`Profile-Update-Interval`, and `Profile-Web-Page-Url` response headers so supported
clients retain traffic usage, expiry, update interval, and account-page metadata.
Only these subscription metadata headers are forwarded; transport and session
headers from the provider are discarded.

Managed server domains connect directly so requests do not fall through to an upstream proxy that cannot resolve these private mappings. Clash and Shadowrocket share four compact host mappings: `xuchengcat.cn`, `*.xuchengcat.cn`, `xuccat.dpdns.org`, and `*.speedtest.xuccat.dpdns.org`. Service subdomains use the wildcard entries instead of per-service host mappings; wildcard entries also generate `DOMAIN-SUFFIX` direct-routing rules. After deployment, update and activate the remote configuration in the client, then reconnect its VPN.

Edit `config/domains.txt` to add or remove hostnames. Use one hostname per line; blank lines and lines beginning with `#` are ignored.

IP values are emitted as YAML strings by PyYAML, which is the expected representation in the `hosts` map.

## ChatGPT routing

`config/gpt.yaml` mirrors the server VPN's GPT dependency domains and preferred
node order. Managed GPT rules take precedence over conflicting provider rules,
including login, challenge, static asset and telemetry dependencies. The existing
`ChatGPT` group contains only nodes with `GPT` in their names, ordered with the
server's US nodes first, then its other eligible nodes. It never includes the
general node selector or DIRECT. A provider that defines ChatGPT but supplies no
GPT-labelled nodes fails explicitly rather than silently routing through arbitrary
nodes. Providers without a GPT category or labelled nodes retain their behavior.

Clash uses a fallback group with an IP-literal health-check URL to avoid recursive
DNS dependencies. GPT domain DNS queries use Cloudflare DoH through that group,
with AAAA and HTTPS/TYPE65 responses disabled for those domains. Node bootstrap
DNS uses direct IP-literal DoH when the upstream has not configured a bootstrap
resolver. Other DNS policies, global IPv6 and the four service Hosts remain intact.

Shadowrocket uses the same eligible node order in its ChatGPT selector and adds
`force-remote-dns` to GPT domain rules. It does not receive Mihomo-specific DNS
parameters. After updating and activating the remote configuration, reconnect the
VPN and select a GPT-labelled node in ChatGPT if a previous selection is cached.
Connectivity checks do not guarantee account-specific ChatGPT access or that a
provider's GPT-labelled exit will always remain usable.

## Local test

PowerShell:

```powershell
Copy-Item .env.example .env
# Edit .env and enter a newly rotated ZeroTier token and the four remaining values.
python -m pip install -r requirements.txt
python -m uvicorn app:app --reload
```

Then request `http://127.0.0.1:8000/s/<random secret>`.

For Shadowrocket, add
`http://127.0.0.1:8000/shadowrocket/<random secret>` as a remote configuration.
Every request fetches both provider formats. Native Shadowrocket nodes populate
`[Proxy]`; the Clash response supplies `[Proxy Group]`, `[Rule]`, DNS settings, and
existing hosts. The service then updates the `[Host]` entries listed in
`config/domains.txt` with the current ZeroTier address. Local configuration files
are not used as generation templates.

The generated `[Host]` section is placed at the end of the profile so Shadowrocket
recognizes and applies the dynamic mappings.
`use-local-host-item-for-proxy = true` is emitted explicitly so those mappings also
apply when a domain is routed through a proxy policy instead of `DIRECT`.

To create a file for local import testing from the configured remote subscription:

```bash
python3 scripts/generate_shadowrocket.py
```

The output is `local/shadowrocket.generated.conf`. The `local` directory is ignored
by Git because the generated profile contains node credentials. Use `--output` to
select another destination.

The converter currently accepts VMess nodes, including WebSocket and TLS options.
If the upstream contains another protocol, the request fails explicitly instead of
silently publishing an incomplete subscription.

The application automatically loads `.env` only for local execution. Render ignores
this file and receives the configured values from its environment-variable settings.

## Security and operation

- Revoke the API token previously placed in `changehost.bat`; it was exposed and should not be reused.
- Keep this repository private if its base configuration reveals server names or proxy information.
- The URL token protects the subscription endpoint. Treat the full subscription URL as a secret; anyone with it can retrieve the returned configuration.
- The endpoint does not persist generated output. Therefore restarts and deploys cannot lose the current host address.
- The service deliberately does not use `physicalAddress`: that field is a ZeroTier member ID, not an IPv6 address.

## Cloudflare verification routing

Cloudflare documents that using different source IPs for a challenge and its
solution can cause verification loops:
https://developers.cloudflare.com/cloudflare-challenges/concepts/how-challenges-work/

The GPT policy now owns both `challenges.cloudflare.com` and
`challenges.cloudflare-cn.com` as **suffix** rules, including their subdomains.
It removes conflicting exact/suffix rules and exact/child DNS policies within
these two challenge namespaces. These requests and DNS use the same ChatGPT
group as the managed ChatGPT sites. Unrelated Cloudflare CDN domains, IP ranges,
managed server DIRECT rules and other website policies are preserved.

This fixes the previous root-only override, which left child challenge requests
and more-specific DNS policies on another upstream policy. It is not a universal
fix for every Cloudflare-protected website: a site routed through Copilot, the
general selector or DIRECT can still have a different exit from ChatGPT. Identify
the affected site and align its rule and these shared challenge endpoints with
the same stable exit; one shared endpoint cannot infer the originating browser
tab from an HTTPS hostname rule. Do not blanket-route all Cloudflare addresses.

A successful configuration test or HTTP request is not proof of a successful
browser challenge. Refresh and activate the updated client profile, clear old
connections by reconnecting the proxy, then manually retry the affected page.
If it still fails, record the site domain, challenge hostname, selected node,
matched rule, client version and any Cloudflare error/Ray ID. The changes do not
automate or bypass the human verification itself.

### Mojie bookmark

The Homepage bookmark points at `https://mojie.me/#/dashboard`. The observed
upstream profile contains `DOMAIN,mojie.me,DIRECT` before its general mojie rule.
A direct request timed out during diagnosis; a proxied request reached Cloudflare
and returned its normal browser challenge (HTTP 403 with `cf-mitigated: challenge`).
That response proves challenge delivery, not a successful verification/login.

`mojie.me` is now a `DOMAIN-SUFFIX` managed rule in the same ChatGPT group as the
challenge endpoints. `verification_site_domains` lists domains whose conflicting
exact/child route and DNS policies must be removed. Other provider domains and
subscription endpoints are not automatically added. The Homepage bookmark itself
is unchanged because the existing address is reachable through a proxy.
