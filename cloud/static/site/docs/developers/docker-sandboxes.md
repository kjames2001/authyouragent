# Docker Sandboxes

[Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) (`sbx`) runs coding agents such as Claude Code, Codex and OpenCode in a microVM. Each microVM has its own kernel, filesystem and network. Your vault fits alongside it:

- The vault's MCP server runs on your computer, outside the sandbox. Docker's MCP gateway is the only way the agent reaches it.
- The agent's key and the vault token stay on your computer. The agent can ask the vault to act, but it can't copy your agent's identity and use it anywhere else.
- Sign-ins, payments and other sensitive steps still go to your phone.

Tested with sbx 0.55.0 on Linux.

## 1. Start the vault

On the computer that runs `sbx`:

```sh
pip install "authyouragent[mcp]"
authyouragent vault up --agent-id ag_... --key /path/to/agent-key.pem
```

Your agent's `ag_...` id comes from **Agents → Add an agent** in the app, along with the key file. See [Take over](/docs/developers/takeover) for a vault on another machine.

## 2. Register the vault's MCP server with sbx

`sbx mcp add` has no option for environment variables, so put them in a small script:

```sh
mkdir -p ~/.authyouragent
cat > ~/.authyouragent/sbx-mcp.sh <<'EOF'
#!/bin/sh
export AYA_AGENT_ID=ag_...
export AYA_KEY_FILE=/path/to/agent-key.pem
export AYA_VAULT_URL=http://127.0.0.1:7801
export AYA_VAULT_TOKEN_FILE="$HOME/.authyouragent/vault/token"
exec authyouragent-mcp
EOF
chmod 700 ~/.authyouragent/sbx-mcp.sh

sbx mcp add authyouragent --command "$HOME/.authyouragent/sbx-mcp.sh"
sbx mcp ls
```

The listing shows `authyouragent   local stdio   ready`. Use the full path to `authyouragent-mcp` in the script if it isn't on the PATH of the `sbx` daemon.

## 3. Start a sandbox with the vault

```sh
sbx run claude --static-mcp authyouragent
```

`--static-mcp` preloads only the servers you name. To add the vault to a sandbox that is already running, use:

```sh
sbx mcp load authyouragent --sandbox <name>
```

The agent sees the vault's tools (`navigate`, `read_page`, `request_approval`, `fill_secret` and the rest) under their usual names, next to the gateway's own tools.

## 4. Keep the network closed

```sh
sbx policy init deny-all
```

With `deny-all`, the agent inside the sandbox can't open websites, your vault or ports on your computer. Every website it reaches goes through the vault, and the vault asks your phone. Allow only the hosts the agent needs for its coding work, such as its model provider and package registries.

## Check it

Ask the agent: "Use the authyouragent tools to check your status, then open https://example.com and tell me what it says." It should call `check_agent_status`, `navigate` and `read_page`, then `end_session`.

## Good to know

- **Approval waits:** an approval can take up to about 5 minutes while you decide. Make sure the agent's MCP call timeout is longer than that.
- **HTTPS inside the sandbox:** the sandbox proxy decrypts the HTTPS traffic it forwards. That doesn't affect the vault, because the requests are signed on your computer. Don't run the Auth Your Agent SDK inside the sandbox with a real key; use the MCP server as shown above.
- **Licence:** `sbx` is Docker's own software, free for local use, and needs a Docker account. Auth Your Agent doesn't depend on it.
