# rsim

rsim compiles collected snapshots into immutable Rust network functions, computes routing convergence and traces packet sets and replies. The scale target is 10,000 routers and 50,000 endpoints or more.

## Choose a task

- For network queries, collection failures and change assessments, use the [rsim operator skill](.agents/skills/rsim/SKILL.md).
- For changes to this repository, follow the contributor instructions below. Use [rsim-new-function](.agents/skills/rsim-new-function/SKILL.md) for a network function or [rsim-lower-stanza](.agents/skills/rsim-lower-stanza/SKILL.md) for vendor input.

## Contribute to rsim

- Check `git status -sb` and the current revision. Preserve unrelated changes. For a review, identify the exact revision and keep the checkout unchanged.
- Match each changed file against [CONTRIBUTING.md](CONTRIBUTING.md). Read every matching guide. For vendor changes, include [ingestion](docs/contributing/components/ingestion.md) and each [affected platform](CONTRIBUTING.md#vendor-changes). Include fixtures and integration tests when identifying the platforms.
- Use the [engineering requirements](docs/contributing/engineering.md) for code and review, the [test instructions](docs/contributing/testing.md) for verification and the [writing guide](docs/contributing/writing.md) for all text, including replies.
- Use the [README](README.md) for examples and the [user guides](docs/src/content/docs/rsim/) for documented behaviour.

## Before changing architecture or behaviour

- Use the task and any linked issue to identify the expected result. Find a test that exercises the affected behaviour or describe the input and result for a new test.
- Compare the documented behaviour with the code and tests. If they disagree, report the relevant section, code location and effect on users.
- If two interpretations of the task would give users different results, ask the maintainer which result to expect. Continue independent work.

## Build location and disk

- Use CI or the owner's Kubernetes cluster for Rust compilation, checks, tests, lint, benchmarks, container builds and local servers. This applies to individual crates too.
- On the owner's laptop, local editing, read-only inspection, `cargo fmt` (use `cargo fmt --all -- --check` for verification), `npm --prefix ui run build`, `npm --prefix ui test` and `npm --prefix docs run build` are allowed. Run heavier local commands only when the owner explicitly allows them for the task. Do not solicit an exception.
- Share the main checkout's `target` across local worktrees. Set `CARGO_TARGET_DIR` to its absolute path for other checkouts. Respect an explicitly configured shared location. Never create a target per branch, benchmark or diagnostic.
- Before an authorised full build, release build or benchmark, run `df -h` on the actual target volume. Use its nearest existing parent if the directory does not exist. Below 20 GB free, skip that run and report the volume and available space. Continue independent checks.
- If `target/debug/incremental` exceeds 20 GB, report its size. Do not delete build caches, move data, remove worktrees or prune branches without approval. Use worktrees instead of source copies. Clean up scratch files created for the task.
- Read existing CI results with `gh pr checks` or `gh run view --log-failed`. Push, dispatch jobs or modify shared infrastructure only when authorised.

## Correctness rules

- Follow a change from vendor input through lowering, routing, forwarding and the reported result. Preserve source spans, VRF scope and declared dependencies at each boundary.
- Return `Unknown` with a cause for affected packets when evidence cannot decide the outcome. Keep unrelated traffic decidable. Distinguish missing data, unsupported behaviour, resource limits and internal errors.
- Preserve original and current headers, per-branch `FlowState` and reply context. Verify each forwarding alternative and flood copy partitions its input. Compare sets with singletons only under equivalent initial state and flow semantics.
- Keep the simulation deterministic. Preserve meaningful policy and event order. Use virtual delays. Keep device I/O, wall clocks and randomness outside the engine.
- Check withdrawals and incremental builds against full builds with equivalent runtime state. Verify actual query outcomes as well as structural equality. A capped calculation needs an explicit unresolved result.
- Keep vendor defaults in profiles. Classify each stanza. Keep fixtures out of production dependencies. Explain each unsafe operation and its caller invariants.

## Verification

- Use the narrowest relevant test first, then check affected integrations. Add regression cases for changed behaviour. Never alter existing tests or regenerate expected answers just to make a failure pass.
- In an approved build environment use `cargo check --workspace --all-targets --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` as applicable.
- For CI parity, follow `.github/workflows/ci.yml`, `.github/workflows/nightly.yml` and `.config/nextest.toml`. Run engine sweeps separately. The normal suite skips slow end-to-end tests. Check Deep verification for routing, scenario and solver changes.
- For regressions, compare the same workload and profile across revisions. Separate fixture changes from code changes. Measure each expensive phase before attributing a cause. Report the workload, thread count, runtime and peak memory when available.

## Repository and communication

- This repository is public. Keep real data, credentials, private hostnames, design notes and benchmark reports outside it. Use documentation addresses and synthetic secrets in fixtures. Keep collection data and environment files outside the checkout.
- Keep tracked documentation current. State the outcome first. Give evidence, checks run, blocked checks and material uncertainty. Distinguish local results from existing CI results. Use plain language without decorative glyphs.
- Omit praise, apologies, restatements of the request and unsolicited offers. Present options only when the maintainer must decide. Claim only results supported by the evidence.
