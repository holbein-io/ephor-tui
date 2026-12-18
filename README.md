# ephor-tui

A keyboard-only terminal client for [Ephor](https://github.com/holbein-io/ephor), in the spirit of Midnight Commander with vim keys: namespaces on the left, their findings on the right, triage without leaving the terminal.

```
 Ephor  dev-user  http://localhost:8080                       status:open,triaged  KEV  sort:priority
┌──────── Namespaces ────────┐┌──────────────────── Findings: prod-payments ─────────────────────────┐
│Namespace       P0  P1  P2  ││  Tier CVE             Package           Sev   EPSS KEV  WL Status    │
│/ all namespaces 4  38  48  ││* P0   CVE-2024-3094   xz-utils          CRIT  0.97  ●    3 open      │
│prod-payments    3  12  40  ││  P1   CVE-2023-44487  golang.org/x/net  HIGH  0.94  ●    5 triaged   │
```

Scope: browsing, quick triage (status, comments, tagging for bulk changes) and triage sessions (prepare, then decide finding by finding). Bulk plans and the triage report stay in the dashboard.

## Install

Download an archive for your platform from [Releases](https://github.com/holbein-io/ephor-tui/releases) (`checksums.txt` lists SHA-256 sums), or build from source with `make build`.

## Run

```bash
make build
./bin/ephor-tui                                  # http://localhost:8080
./bin/ephor-tui -server https://ephor.example    # or EPHOR_SERVER
```

Against the local dev stack (`docker compose up` in the ephor repo) no login is needed: the API injects a development user.

### Authentication

A bearer token is sent when one is configured:

- `EPHOR_TOKEN=<token>`, or
- `-token-cmd "oc whoami -t"` (or `EPHOR_TOKEN_CMD`), run on each start so short-lived tokens stay fresh.

On OpenShift this needs the oauth-proxy in front of Ephor to accept bearer tokens (`--openshift-delegate-urls`, with the proxy's service account bound to `system:auth-delegator`).

Extra headers can be added with `-header "Name: value"` (repeatable), e.g. to reach the API directly over a port-forward, where it trusts the `X-Forwarded-User` and `X-Forwarded-Groups` headers normally set by the proxy.

## Keys

Vim-style movement, `␣` (space) as leader. `?` shows every binding; it is generated from `internal/keymap`, which is also what the UI dispatches through.

| Key | Action |
|---|---|
| `j` `k` `gg` `G` `ctrl+d` `ctrl+u` | move |
| `h` `l` `tab` | focus left / right panel |
| `⏎` | open finding detail (workloads, comments) |
| `]p` `[p` | next / previous P0 |
| `/` `n` `N` | find in loaded rows |
| `s` | set status |
| `c` | comment |
| `t` `V` `*` `u` | tag row, visual range, tag all, untag |
| `␣f…` | filters: `k` KEV, `d` running, `x` fixable, `o` open only, `c` clear |
| `␣o…` | order: `p` priority, `s` severity, `e` EPSS, `l` last seen |
| `␣y…` | yank (OSC 52, works over SSH): `c` CVE, `p` package |
| `:` | command line, e.g. `:sev crit,high`, `:status all`, `:epss 0.1`, `:ns prod`, `:mark fp` |
| `␣l` `:log` | messages of this run; `⏎` shows details, for API errors the request, trace id and response |
| `q` | quit |

Status and comments apply to the visual range, else the tagged rows, else the row under the cursor.

### Triage sessions

`␣t` switches between findings and triage sessions.

1. `:new` creates a session (today, or `:new 2026-12-24`); you are its lead. It opens the findings screen to pick findings for it.
2. Filter and tag as usual, `a` adds the selection; repeat as often as needed. `◆` marks findings already in the session, `esc` goes back to it. `a` on a preparing session picks more findings later. On the session, `p` cycles the priority flag, `c` edits the prep note and `dd` removes a finding.
3. `:start` opens the session for decisions. `⏎` shows a card per undecided finding: `r` needs remediation (assignee, target date, priority, note), `a` accepted risk, `f` false positive, `h` `l` previous / next. The next card opens after each decision.
4. `:complete` closes the session; `:complete!` also when findings are left undecided. `:cancel` drops it.

## Development

```bash
make test
make fmt vet lint
```
