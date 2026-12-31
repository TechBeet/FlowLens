# FlowLens Documentation

Skeleton site (M8 W4 item 4) covering the four areas the plan requires:
**installation**, **architecture**, the **MCP protocol** and
**troubleshooting**.

| Page | What it answers |
|---|---|
| [Installation](install.md) | How do I install/uninstall, which channels exist, what does the service register? |
| [User interface](ui.md) | What do the 14 columns, filters, structure tree and detail panes show, and what proves decrypted HTTPS end to end? |
| [Architecture](architecture.md) | How do the dual rings, the WFP callout and the auto backend selector fit together? |
| [MCP protocol](mcp-protocol.md) | What can a client call over the pipe/HTTP transport? |
| [Troubleshooting](troubleshooting.md) | Driver won't load? Auto fell back? WebView2 missing? Verifier reports? |
| [Security](security.md) | What is the trust model, how is the CA key and the control pipe protected, what does the redaction pipeline guarantee? |
| [Roadmap](roadmap.md) | Where does the project stand, what do the P1-P6 tracks cover, and which prerequisites remain external? |

This site is built with [mdbook](https://rust-lang.github.io/mdbook/) in
the CI `docs` job (`mdbook build docs/site`) so the pages can never rot
silently.
