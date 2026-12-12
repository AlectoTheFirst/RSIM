# Project references

## Required reading for architecture and behaviour changes

Resolve the paths below from `../rsim-project/` beside the main rsim checkout. In a linked worktree, the first entry of `git worktree list --porcelain` identifies that checkout.

1. Read the relevant rationale in `PROJECT_SUMMARY.md` first. Use `STATUS.md` in rsim for implementation progress.
2. Read `BUILD_BRIEF.md` sections 2 and 3, the sections covering the change and the applicable owner decisions in section 15.
3. Read the relevant design sections below, including decisions and open questions. Follow references across components when a change affects more than one stage.
4. Check the requirement against the current code and tests. Identify an observable acceptance criterion before editing. Report any conflict as described in `AGENTS.md`.

| Scope | Build brief sections | Related documents |
|---|---|---|
| Functions, packet sets, NAT and replies | 4 to 7 | `design/step-2-packet-set.md` |
| VLANs and layer 2 | 18 | `design/vlan-tags.md`, `design/spanning-tree.md` |
| Collection, storage and ingestion | 9 | `design/step-3-collect.md`, `design/vendors.md` and the relevant vendor document in `design/` |
| Routing, convergence and RIB guard | 8 and 11 | `design/step-4-routing.md`, `design/bgp.md`, `design/rib-fib.md` |
| Scenarios, deltas and reload | 10 | `design/step-5-what-if.md`, `design/twin-reload.md`, `design/blast-radius-summary.md` |
| Delay, QoS and function view | 12, 16 and 17 | Check section 15 for unresolved decisions |
| CLI, MCP, REST and terminal client | 15 | `design/step-1b-cli-mcp.md`, `design/http-api.md`, `design/rsim-tui.md` |
| UI, data and deployment | 3 and 15 | `design/ui-design-language.md`, `design/data-layer.md`, `design/deployment.md` |
| Verification and performance | 14 | `design/test-strategy.md`, `design/scale-plan.md`, `benchmarks.md` |

Check the approval status of individual decisions. A proposal, discussion or benchmark alone does not establish a requirement. Do not read or use `archived_do_not_read_or_use/` or substitute backup copies for missing specifications.

## Work order and documentation

- For planned work, consult `roadmap.md` and section 13 of `BUILD_BRIEF.md`. Follow the agreed sequence and the completion criteria for the relevant step.
- For vendor commands and parsing, consult the tested behaviour in `../HST/` beside the main rsim checkout.
- Keep public usage docs in rsim's `docs/` and README. Keep design notes, private fixtures, reports and benchmark records in rsim-project. Do not copy private content into public issues, commits or pull requests.

## Crate rules

`.claude/rules/` holds the description and the commands of each crate and of the UI. Each file has a `paths` field, and Claude Code loads the file when it reads, writes or edits a file that matches. For a question about a crate, read its rule file first.

| Rule file | Content |
|---|---|
| `topologies.md` | `rsim-topologies` |
| `contract-cli.md` | `rsim-contract` and `rsim-cli` |
| `core.md` | `rsim-core` |
| `api.md` | `rsim-api` |
| `ui.md` | UI |
| `tui.md` | `rsim-tui` |
| `inventory.md` | `rsim-inventory` |
| `store.md` | `rsim-store` |
| `routing.md` | `rsim-routing` |
| `guard.md` | `rsim-guard` |
| `scenario.md` | `rsim-scenario` and the named scenarios |
| `collect.md` | `rsim-collect` |
| `ingest.md` | `rsim-ingest` |
| `ingest-vyos.md` | `rsim-ingest`, VyOS |
| `ingest-unifi.md` | `rsim-ingest`, UniFi |
| `ingest-velocloud.md` | `rsim-ingest`, VeloCloud |
| `ingest-equinix.md` | `rsim-ingest`, Equinix |
| `ingest-pve.md` | `rsim-ingest`, Proxmox VE |
| `ingest-infrahub.md` | `rsim-ingest`, Infrahub |
| `ingest-nxos.md` | `rsim-ingest`, NX-OS |
| `ingest-iosxr.md` | `rsim-ingest`, IOS-XR |
| `ingest-iosxe.md` | `rsim-ingest`, IOS-XE |
