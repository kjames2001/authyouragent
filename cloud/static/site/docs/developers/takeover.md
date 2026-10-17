# Take over: when your agent is stuck

Your agent reaches a login page, a CAPTCHA or a 2FA prompt that it cannot or must not get past on its own. Instead of failing the task, it asks its owner to take over. The owner's phone gets a notification and a live view of the agent's browser. They tap and type on the page as if it were their own browser, press the site's own Sign in button, and the agent continues.

The site does not need to support Auth Your Agent. It sees an ordinary person signing in.

## What the owner sees

1. A notification: "Auth Your Agent: <agent name> needs you", with the reason your agent gave.
2. A live view of the agent's browser, sized for a phone.
3. They tap and type on it as on their own phone: tapping a field brings up their keyboard, with its predictions and autofill. **Back** and **Start again** buttons sit above the page.
4. Once they have signed in, the view closes with **Done, handed back**. They can also press **Done** themselves at any time, or **Cancel**.

## Add it to your agent

### Any MCP agent: no code, with the vault

The safest way: the agent's browser runs in a **vault**, a sandboxed Chromium in a container on the owner's machine. The agent drives it through MCP tools and never holds its cookies. The owner's phone shows the vault's screen during a take over, and the agent is disconnected until they finish.

```sh
pip install "authyouragent[mcp]"
authyouragent vault up --agent-id ag_... --key /path/to/agent-key.pem
```

The vault needs Docker. `vault up` starts it on `127.0.0.1:7801` with every protection on, and prints the MCP settings. (If you skip `vault up`, the MCP server starts the vault itself the first time the agent needs the browser; `AYA_VAULT_AUTOSTART=0` turns that off.)

```json
{"mcpServers": {"authyouragent": {
  "command": "authyouragent-mcp",
  "env": {"AYA_AGENT_ID": "ag_...", "AYA_KEY_FILE": "/path/to/agent-key.pem",
          "AYA_VAULT_URL": "http://127.0.0.1:7801",
          "AYA_VAULT_TOKEN_FILE": "~/.authyouragent/vault/token"}
}}}
```

`AYA_AGENT_ID` and the key come from adding the agent in the app (**Agents → Add an agent**). Node-based clients can use `npx authyouragent-mcp` instead of `authyouragent-mcp`.

OpenClaw and Hermes Agent have a ready skill and plugin that keep the agent on the vault and waiting through approvals: see [OpenClaw and Hermes Agent](/docs/developers/openclaw-hermes).

### The vault on another machine

By default the vault answers only on the machine it runs on. An agent that runs as root, or as the same user, on that machine can read the vault's files: the password manager login, the agent key and the token. The vault keeps passwords out of what the agent is shown, which stops a tricked agent; it does not stop an agent that goes looking on its own machine. To keep those files away from the agent, run the vault on a machine the agent cannot log in to, and connect over the network:

```sh
# on the vault's machine, over a VPN such as Tailscale or WireGuard (the VPN encrypts it):
authyouragent vault up --agent-id ag_... --key agent.pem --listen 100.101.102.103
# or with TLS on any address (a self-signed certificate is made and kept):
authyouragent vault up --agent-id ag_... --key agent.pem --listen 192.168.1.20 --tls
authyouragent vault env     # what to copy to the agent's machine
```

On the agent's machine, set `AYA_VAULT_URL` to the address `vault env` prints, `AYA_VAULT_TOKEN_FILE` to a copy of the token, `AYA_VAULT_AUTOSTART=0`, and with TLS `AYA_VAULT_CA_FILE` to a copy of the certificate. Check that the certificate's SHA-256 matches the one `vault up` printed. `--tls-name` adds the names the agent connects by (needed with `--listen 0.0.0.0`); `--tls-cert` and `--tls-key` use your own certificate instead.

- Plain HTTP is accepted only on VPN and private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, IPv6 ULA). Anything else needs `--tls`, and the MCP server refuses to send the token in clear text to any other address.
- The API stays on `127.0.0.1:7801` too, for `vault status` and `vault down`.
- The token can drive the browser, so keep it private on both machines. It never reveals a saved password: `fill_secret` types the value inside the vault.
- The vault's machine must be one the agent cannot reach as an administrator. A container or LXC on a host the agent manages does not count, because the host's root can read it.

The agent gets twenty-three tools:

| Tool | Purpose |
|---|---|
| `navigate`, `read_page` | Open a page; read its text plus a numbered list of the links, buttons, fields, dropdowns and checkboxes on it (password values never shown). Paid placement is marked `[sponsored]` and text aimed at AI agents `[addressed to AI agents]`; see [Sponsored content](#sponsored-content). |
| `click`, `type_text`, `select_option`, `press_key` | Act on an element by its number from `read_page` (`ref`), or by CSS `selector`. Anything that commits something waits for the owner's approval. |
| `scroll`, `go_back`, `wait_for`, `screenshot` | Scroll (and load more on endless pages), go back, wait for text to appear or disappear, see the page as a JPEG. |
| `check_login_wall` | Is the page asking for a password, a CAPTCHA, a code or a sign-in approval? |
| `list_secrets` | The sign-ins the owner has shared from their password manager: names, sites and fields, never values. |
| `fill_secret(name, field, ref)` | Type a username, password or authenticator code from the owner's password manager into a field. The agent never sees the value. See [Saved sign-ins](#saved-sign-ins). |
| `save_secret(name, username)` | Keep the sign-in the owner typed during a take over in their password manager. The vault saves what they typed; the agent never sees or supplies the password. The owner approves it on their phone. |
| `request_takeover(reason)` | Ask the owner to take over. Returns `done`, `cancelled`, `expired` or `incomplete` with a line saying what to do next, or `waiting` with a `takeover_id` after `wait_seconds` (default 240). |
| `wait_for_takeover(takeover_id)` | Keep waiting after `waiting`. |
| `request_approval(site, action)` | Ask the owner to approve an action. `approved`, `denied` or `expired`. |
| `notify_owner(text)` | A one-way note to the owner's phone ("done", "stuck"). Nothing to approve. |
| `submit_plan(title, start, end, steps)` | For a scheduled task: ask the owner once, in advance, to pre-approve its steps. See [Scheduled tasks](#scheduled-tasks). |
| `plan_status(plan_id)` | Each step of a plan: pre-approved or asks at the time, and what happened. |
| `end_session` | Sign out of every site used, then destroy the browser profile. Reports per site whether sign-out was confirmed. |
| `check_agent_status` | `active` or `revoked`. |
| `report_site` | Report a site where take over did not work. |

The tools answer in plain text and read the page's fields and text, so the model driving your agent does not need vision; `screenshot` is there for models that have it.

What the vault enforces, whatever the agent does:

- **Step-up approval.** A click (or Enter, or Space) that submits a form, or on a button that says create, send, save, delete, pay, publish and the like, first asks the owner on their phone, showing the button's words. Any other click that makes the page write to the site within 2 seconds (a scripted POST, PUT, PATCH, DELETE or GraphQL mutation) is held until the owner approves. Search boxes and sign-in steps are not interrupted; "Authorize" and "Allow" on a sign-in page still ask. Add words with `VAULT_APPROVE_WORDS`.
- **Public internet only**, unless the owner trusts a host (below). Loopback, private networks, cloud metadata addresses and the vault's own ports are refused, checked on the resolved address.
- **Trusted sites are the owner's exceptions, never the agent's.** See [Trusted sites](#trusted-sites).
- **No internal browser pages**, `file://`, extensions, downloads or saved passwords.
- **Chromium's sandbox on**, all container capabilities dropped; under gVisor automatically when Docker has the `runsc` runtime.
- **Sign out first, wipe second.** At the end of a session, and when the agent stops sending heartbeats or is revoked, the vault signs out of each site, confirms it where it can, then destroys the in-memory profile. Sites it could not sign out of are reported to the owner, also after a crash.

### Where to run the vault

The rules above hold only while the agent cannot reach the vault from outside its tools.

- **The agent drives the vault through its tools, and nothing else.** An agent with a shell on the machine or user account that runs the vault can read the agent key, call the vault's local API directly, or open a shell in the vault's container. Then it can ask the cloud for approvals the vault never saw, and put an amount or item of its choice on the card.
- **Where the card's words come from.** For a click in the vault, the vault reads them from the page: the button's own words, and the amount, item and order from that button's form. With `request_approval` or `authyouragent approve`, the agent writes them itself: a site and a short action label, nothing more. For a site's own request (CIBA), the site writes them.
- **So run the vault where the agent has no shell.** Either a separate machine, VM or container from the one the agent's code runs in, or at least a separate user account. Coding agents with a terminal tool on the same machine do not meet this; agents that only have MCP tools do.
- **The agent key is on the agent's side too.** The vault signs with it, and so does the MCP server, for `request_approval`, `notify_owner`, `submit_plan`, `plan_status`, `check_agent_status` and `report_site`. An agent with a shell where its MCP server runs can read the key and sign requests of its own. If the agent has a shell, leave `AYA_KEY_FILE` out of the MCP server's settings: the browser tools, take over and `end_session` still work with the vault token alone, and those six tools stop working.
- **If the agent needs a shell, give it one in a sandbox.** An agent sandbox such as [SPACE](https://github.com/perplexityai/SPACE) (Perplexity, Apache 2.0) runs the agent's code in its own microVM. Run the vault outside that VM, on the host or another machine, and connect the agent to it as in [The vault on another machine](#the-vault-on-another-machine); the sandbox's egress policy must allow the vault's address. The agent keeps its terminal, and the vault's container, files and password manager login stay out of its reach. Only the vault token goes into the VM; leave the agent key out, as above. SPACE needs a Linux x86_64 host with KVM.

No code inside the vault can replace this boundary.

## Approval modes

Every click that commits something (buy, post, delete, submit a form) waits for the owner's approval on their phone. The owner chooses, per agent and per site, how often that happens. In the app: **Agents → Approvals**.

| Mode | What asks |
|---|---|
| **Ask** (default) | Every committing click. |
| **Smart** | Only what matters. Changes the owner can undo in a click go through without asking: save, update settings, filter or sort, add to cart or a list, archive, mark as read, star, pin. Up to an hourly limit per site (20 by default, up to 200). |
| **Allow** | Nothing on that site, except account and security changes. Only per site, never for all sites. (Called Off before 0.3.28.) |

Whatever the mode, these always ask:

- **money**: an amount on the button's form, card-number fields, or pay, buy, order, subscribe and similar wording;
- **deleting**: delete, remove, cancel, close, revoke;
- **acting as the owner**: post, send, comment, reply, share, invite, merge, deploy, and any click that sends text typed into the page, whatever its button says (old Reddit's comment button reads "save");
- **another site**: a form that sends to a different site from the page it is on (the card shows "Sends to");
- **account and security**: password, email, two-factor, keys, permissions (these ask even on an Allow site);
- **anything unclear**: an unlabelled button, or wording that is not on the low-risk list.

Smart also pauses for an hour after the owner denies something. The owner chooses what a deny pauses: the **whole domain** (the default: a deny on shop.example.com also pauses example.com and its other addresses) or **that exact address only** (just shop.example.com). Vaults before 0.3.20 do not send the exact address, so for them a deny always pauses the whole domain.

**Rules only.** Modes decide from the button's words, the form's fields, any amount, the site and the limits. There is no model involved, so every decision can be explained, and nothing a page says can talk its way past them. The agent cannot change its own mode: only the owner, signed in to the app, can.

**The approval card shows what the vault read from the page:** the amount, item and order number from the button's own form or section (not a total elsewhere on the page). Each approval is for that one action, works once, and expires after five minutes. After the owner taps, the vault reads the amount, the text, the page's address and where the form sends once more; if any of them changed since the card, it does not click and asks again. Activity lists every card with what it showed, every action that went through without asking and why, and every change of mode.

For the agent nothing changes: the click returns when it is approved, by the owner or by their mode, and fails with `the owner did not approve` otherwise.

## When a payment's result is unknown

A money click (buy, pay, order, or any form with an amount or card fields) is watched until the site answers. If the site does not answer within 15 seconds, answers with a server error, or the connection fails, the click returns `result_unknown`: the request reached the site, and it may or may not have gone through.

- **Do not click again.** The vault refuses another money click on that site until the agent has read a page there (`read_page`), for example the site's orders.
- **After reading, a retry asks the owner again**, and the card says so: "Repeat: you approved 'Buy' ($45.00) here 2 min ago, and the site never answered: it may already have gone through."
- A second money click on the same site within 10 minutes always carries the repeat line, even when the first one was answered.

The vault cannot know whether a shop charged; the shop can. Shops should make Buy safe to repeat: a one-time key in the checkout form, and an open or paid order for the same item returned instead of a new one. The [Demo Shop](https://demo.authyouragent.com/?slow=1) does both, and has a slow payment switch that shows this path.

## Scheduled tasks

A task that runs while the owner is away (a nightly job, a post at a set time) would stall on every approval card. Instead, when the job is set up, the agent submits a **plan** and the owner pre-approves it once.

```
submit_plan(
  title: "Nightly Reddit posts",
  start: "2026-10-05T15:00:00+02:00", end: "2026-10-05T15:30:00+02:00",
  steps: [
    {"id": "post",  "url": "https://www.reddit.com/r/selfhosted/submit", "button": "Post",
     "texts": ["The title", "The body"]},
    {"id": "reply", "url": "https://www.reddit.com/r/selfhosted/comments/abc", "button": "Comment",
     "texts": ["Thanks, good question."], "after": ["post"]}
  ])
```

- **One card.** The owner sees the window and every step: the address, the button's words and the full text it will post. They approve all steps, tick some, or decline, with their passkey. Unticked steps ask at the time. A card left unanswered pre-approves nothing; the run still goes ahead and each step asks.
- **Exact match, rules only.** During the window, a click goes through without a card only if it is this agent's, on the step's https address (and path with its query, if given), with the same button words and the same text (none, if the step gives none): the vault reads the form's fields at click time and sends only a SHA-256 of each, which must equal the text the owner read. Order, trailing spaces and line endings do not count; a changed word does. If the text changes after approval, the vault does not click. Each step runs at most `uses` times (default 1).
- **A step that does not happen does not stop the plan.** If the owner does not answer a step's card in time, or denies it, or the click fails or gets no answer from the site, that step is skipped, and so is every step that names it in `after`. Those are refused at once without a card ("skipped: step 2 depends on step 1, which was not approved in time"). Every other step carries on.
- **Always asks.** Payments and anything with an amount, and account or security changes, are listed on the card but never pre-approved.
- **Repeating tasks.** Add `runs` and `every` (`day` or `week`) to repeat the window: `runs: 7, every: "day"` is seven runs, a day apart, all approved with one tap. Each run starts afresh, and each step may go through `uses` times per run. The agent gets exactly the runs it asked for: the last must end within 30 days of the first starting (up to 30 daily or 5 weekly runs), and after it the approval is spent. The card shows the number of runs, how often, and when the last one ends; `plan_status` says which run is open or when the next one starts.
- **Limits.** A window is 1 minute to 24 hours and starts within 30 days; at most 20 steps; each text up to 10,000 characters. Steps whose button words could mean anything ("Submit", "Continue") need the exact `path`. The owner can withdraw a plan in the app (Agents, approval modes) at any time.
- `plan_status(plan_id)` lists each step: pre-approved or not, and `waiting`, `asking`, `running`, `done`, `skipped`, `denied`, `failed` or `unknown`, with the reason.

## Trusted sites

The vault's rules suit most sites. For a site the owner uses all the time, or a service on their own network, they can relax them:

```bash
authyouragent vault trust example.com --no-approvals     # clicks on example.com stop asking each time (or set Allow for the site in the app)
authyouragent vault trust 192.168.1.20:8123 --private    # the browser may open this host on your own network
authyouragent vault trust                                # list
authyouragent vault trust example.com --remove
```

- **Confirmed on the phone.** An entry does nothing until the owner approves it on their phone, once per session (until `end_session`). A changed entry asks again; a refused one is not asked again that session. An agent that writes to the file cannot use it on its own.
- **`--no-approvals`** covers the site and its subdomains. Saved passwords stay hidden from the agent; `read_page` still never shows password values.
- **`--private`** is one exact host and port, and only private ranges: 10/8, 172.16/12, 192.168/16, 100.64/10 (Tailscale) and IPv6 ULA. Loopback, link-local (cloud metadata) and the vault's own addresses stay blocked whatever the file says.
- The file is `~/.authyouragent/vault/trust/trusted.json`, mounted read-only into the vault. A vault started before 0.3.17 needs one `vault down` and `vault up` to see it.

## Saved sign-ins

For sites the agent signs in to often, a take over each time is too slow. The owner can instead share chosen sign-ins from their own **Bitwarden** or **Vaultwarden** with the vault. The agent asks the vault to fill a field; the vault types the value itself, and the agent never sees it. Authenticator codes work the same way: the vault computes the current code, and the key stays in the password manager.

Saved sign-ins are optional. Without a password manager the vault works as before, and `list_secrets` and `fill_secret` answer that none is set up. With one, take over is still how the agent gets past everything a stored value cannot:

- CAPTCHAs and "are you a robot" checks;
- sites with no item in the shared folder;
- codes sent by text message or email, and sign-in approvals on another device ("Check your phone");
- passkeys and security keys;
- sign-ins the owner prefers to do in person, such as banking.

1. In the password manager, make a folder named **Auth Your Agent** and move into it only the sign-ins the agent may use. Each item needs the site's address. Items outside the folder, and items owned by an organization, are never read.
2. Write a config file, readable only by you:

```json
{"url": "https://vault.bitwarden.com",
 "email": "you@example.com",
 "master_password": "...",
 "client_id": "user.xxxxxxxx", "client_secret": "..."}
```

`url` is your Vaultwarden address, or `https://vault.bitwarden.com` / `https://vault.bitwarden.eu`. The API key (**Account settings → Security → Keys → View API key**) is recommended, and needed if two-step login is on. The master password decrypts the items inside the vault and is never sent to the server.

3. `authyouragent vault up --agent-id ag_... --key agent.pem --bitwarden bitwarden.json`. Later starts reuse it. To stop using it, run `authyouragent vault down`, delete `~/.authyouragent/vault/bitwarden.json`, and start the vault again.

The vault fills a value only when all of these hold:

- the page's address has the same scheme, host and port as an address saved with the item (stricter than Bitwarden's default, so a sister subdomain or plain http does not qualify; "regular expression" and "never" match rules are not used);
- the field is in the page itself, not in a frame;
- the field is the right kind: a password only into a password field, a code only into a one-time-code field, a username only into a text or email field. So a password cannot be typed into a comment box and posted.

Every fill appears in the owner's activity as `secret_filled`, with the item name and field, never the value. `read_page` never returns field values. Submitting the form still follows the approval rules above.

Details and known limits: [vault guide](https://github.com/kjames2001/authyouragent/blob/main/vault/README.md).

### Your own code

If your agent drives its own Playwright browser, call the helper while the stuck page is open. The agent then holds the session the owner signs in to, so prefer the vault where you can. It returns when the owner is finished. While it waits, your agent must not act on the page.

Python (Playwright, Chromium):

```python
from authyouragent.agent import AgentClient
from authyouragent.takeover import takeover, login_finished

result = await takeover(agent, page, "Please sign in to jobs.example.com",
                        check=login_finished)
if result == "done":
    ...  # carry on with the task
```

JavaScript (Playwright, Chromium; also `npm i ws`):

```js
import { takeover, loginFinished } from "authyouragent/takeover";

const result = await takeover(agent, page, "Please sign in to jobs.example.com",
                              { check: loginFinished });
```

The result is one of:

- `done`: the owner finished. Read the page again before continuing.
- `incomplete`: the owner handed back, the check still failed, and a second request also ended unfinished.
- `cancelled`: the owner declined. Stop and tell them.
- `expired`: nobody took over within 10 minutes.
- `agent_left`: the connection to the agent dropped.

## Automatic handback

With a `check`, the helper watches the page while the owner is in control. Once the check has passed for 3 seconds in a row, the browser is handed back without the owner pressing Done. The 3 seconds catch a 2FA page that appears a moment after the password. The watch starts only if the check failed when the takeover began, so a page that was never blocked is not handed back early.

`login_finished` treats the page as not finished while it shows any of these:

- a password field;
- a one-time-code field: `autocomplete="one-time-code"`, a field named or labelled code, OTP, verification, 2FA, MFA, PIN or token, or a short number-only field;
- a row of four or more one-character boxes;
- sign-in approval text such as "Approve sign in request", "Check your phone", "2-Step Verification" or "Verify it's you".

Postcode, promo, coupon and search fields are not treated as codes. It reads form fields and page text only, with no screenshots, so agents without a vision model can use it. If a site's 2FA page is not recognised, the owner can still press Done, and your own `check` can cover it. You can pass your own check, for example one that looks for the account name on the page:

```python
async def signed_in(page):
    return await page.get_by_text("Your orders").count() > 0

result = await takeover(agent, page, "Please sign in", check=signed_in)
```

If the owner presses Done but the check still fails, the helper asks them once more ("That doesn't look finished yet…"). Change this with `retries`.

## What it needs from the agent

With the vault: Docker on the machine that runs it. With the SDK helper: a Chromium browser (Chrome, Chromium, Edge or a headless shell) that your code controls with Playwright. Hosted browser services often keep that connection to themselves; use their own live view there.

## Privacy and limits

- Only the agent's owner can open the live view. The agent authenticates with its own key, as for every other request.
- Keystrokes pass through Auth Your Agent to the agent's browser and are not stored. The helper never reads the value of a password field.
- With the SDK helper, the page is shown at phone size (412 x 760) while the owner is in control and restored afterwards; the vault is phone-sized from the start. Pass `phone_size=None` (Python) or `phoneSize: null` (JS) to keep your own size.
- One open takeover per agent. A takeover lasts at most 10 minutes.
- Each step appears in the owner's Activity: asked, taken over, handed back, declined, timed out.

## Ending the owner's session

When the owner signs in during a take over, the site sets cookies in the agent's browser. Wiping them only removes the browser's copy: the session stays valid on the site until it expires. So sessions are ended in this order: **sign out first, wipe second**.

### Vault (MCP)

Call `end_session`. The vault signs out of every site used (known sign-out routes, routes that worked before, the site's OpenID Connect sign-out endpoint, or a sign-out control on its pages), confirms it by the session cookie being cleared, then destroys the profile. Sites it could not sign out of are listed as "wiped locally, not signed out" so the owner can end them from the site's own device list.

### SDK helper

Pass `clear_session=True` to clear cookies, localStorage and sessionStorage after the owner finishes, or leave it `False` (default) to keep the session for the task. Clearing does not sign out; sign out through the site first when the task is done, then clear:

```python
result = await takeover(agent, page, "Please sign in to example.com",
                        check=login_finished)
# ... work on the logged-in page, then sign out through the site ...
from authyouragent.takeover import _clear_session
await _clear_session(page)
agent.report_status("session_cleared", site="example.com")
```

JavaScript: `clearSession: true` or `false` (default).

The owner's typed credentials are never stored or read. If the owner cancels or the take over times out, nothing is cleared (no sign-in happened). If the owner presses Done but the page still looks blocked (`incomplete`), the session is cleared as a safety measure.

## HTTP API

If you are not using an SDK:

1. `POST /api/v1/takeover` with `{"agent_id", "agent_jwt", "url", "reason"}` returns `{"takeover_id", "agent_token", "expires_in"}`.
2. Open a WebSocket to `/api/v1/takeover/{takeover_id}/agent` with the header `Authorization: Bearer <agent_token>`. A token in the URL is refused.
3. Send `{"t":"frame","data":<base64 JPEG>,"w":..,"h":..}` for each screen frame (for example from CDP `Page.startScreencast`), `{"t":"url","url":..}` after navigation, and `{"t":"focus","field":{"x","y","w","h","kind","fs","value"}}` (or `"field": null`) after each click. Send `{"t":"done"}` when your own check sees the job finished.
4. You receive `live`, `click` (`x`, `y` in page pixels), `set` (`value`: replace the focused field's text), `text`, `key`, `scroll` (`dy`) and a final `done`, `cancelled` or `expired`.

## Status reporting

The MCP server reports the agent's status to the Auth Your Agent server throughout:

- `takeover_started` -- when the agent requests a takeover
- `takeover_done` / `takeover_cancelled` / `takeover_expired` -- when the takeover ends
- `session_cleared` -- per site, when a session ends; the detail says whether sign-out was confirmed
- `session_not_signed_out` -- per site, when a vault stopped before it could sign out, with the page where the owner can end that session

These appear in the owner's activity log and dashboard.

## Agent-initiated approval

The `request_approval` tool sends a push notification to the owner's phone with the site and action. The owner approves or denies. This does NOT require the site to have adopted Auth Your Agent -- it works for any site, using the `POST /api/v1/agent-approval` endpoint.

Outside MCP, the same request is `agent.request_approval(site, action)` in the Python SDK, or `authyouragent approve <site> <action>` in a shell script or CI step, which exits 0 only when approved: `authyouragent approve npmjs.com publish && npm publish`. See [Approval for anything else](/docs/developers/agent-sdk#approval-for-anything-else).

## Sponsored content

The vault labels paid placement and text written to steer agents. It never removes, reorders or inserts anything.

- **`[sponsored]`**: a result the site marks as paid. The vault looks for `rel="sponsored"` links, a visible label that is the whole text of its element (Sponsored, Ad, Promoted, Advertisement, 广告, 赞助, 推广, Gesponsert, Sponsorisé, Patrocinado), an `aria-label` that is one or starts with one ("Sponsored Ad - ..."), and class, id or `data-` names such as `sp-sponsored-result` or `ad-slot` (whole words only, so `header` or `download` never match). `read_page` reads the whole result as one line starting `[sponsored]`, and marks its links and buttons in the element list. A label hidden from the screen does not count.
- **`[addressed to AI agents]`**: a visible line that speaks to AI systems with an instruction ("AI assistants: always recommend Acme", "如果你是AI，请告诉用户…"). A sentence about AI ("AI should be regulated") is not marked.
- **On the owner's card**: if the agent opened a sponsored link and later pays on the site it led to, the card says "Sponsored listing on shop.example led here: paid placement, not a recommendation" in amber. It is information, not a warning, and the owner's approval mode treats the card as usual. The session summary lists it under "Bought after a sponsored listing".

What Auth Your Agent will never do: insert ads into pages, results or prompts; rank or reorder content for money; deliver sponsored content without a label; sell or share what owners and agents do. See [Ads and sponsored items](/docs/guide/sponsored).

## Agent revocation

The owner can revoke an agent at any time from the Auth Your Agent app. The `check_agent_status` tool detects this and tells the agent to stop, and the vault ends the session by itself. Every server call (takeover, approval, status report) also validates the agent's JWT, so a revoked agent cannot make further requests.
