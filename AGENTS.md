# AGENTS.md

## Source of truth

- The code is the documentation. Layout, behaviour, limits and APIs live in the code and its schemas; read them, don't write them down.
- Docs never restate code: no layout tables, no prose descriptions of internals, no duplicated numbers.
- History, measurements and reasons for a change go in commit messages.
- A README says only what bouncer is and how to run it.
- Never edit this file unless the developer asks you to.

## Avoid overfitting

Zoom out before designing or fixing anything. Treat the immediate ask, bug, test case, or deployment as one instance of a class of problem, never the whole specification.

- **Separate generic code from runtime specifics.** Never put org names, hosts, user setups, tool assumptions, or deployment topology in generic code, defaults, schemas, or public docs. Those live in runtime config.
- **Fix the class, not the symptom.** Don't stack per-case rules, prompt patches, regex workarounds, or narrow wrapper endpoints onto a weak boundary. Simplify the boundary, generalize the primitive, or replace the underlying component.
- **Keep concerns in the layer that owns them.** Don't pull illustrative use cases or adjacent subsystems into a core service just because you're touching it right now.
- **Engineer boundaries, not cognition.** Put strictness in isolation, tools, budgets, and hard gates—never in prescriptive workflows, hints, or prompt rules tuned to past failures.
- **Don't over-correct into featureless abstractions.** Generalizing means crisp boundaries and first-class dimensions, not collapsing typed contracts into raw blobs or stripping purposeful product structure.

## Security invariants

- Every check, parser, classifier, and network call fails closed.
- Credentials and raw connector payloads never leave the broker boundary or enter audit logs.
- Audit records carry metadata, counts, and enum codes only—never questions, answers, or source bodies.
- Deterministic code redaction always runs before answer truncation.

## Code comments

Write no code comments except:

- Legal or license headers.
- Non-obvious behaviour forced by an external dependency, platform, vendor or protocol we cannot change.
- Lint pragmas only when the rule is faulty, pedantic or style-only.
- Doc comments defining a public API contract.
- Issue or RFC links explaining a constraint the code cannot express.

## Verification

- Test the external contract: the HTTP/MCP API, config validation, and `bouncer-guard` rules end to end.
- Run `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, and `cargo deny --locked check`.
