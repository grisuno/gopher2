# orphans

*Community 2 | 1 files | cohesion 0.00*

## Definition

This community groups 1 file(s) rooted at `root` with dominant language sh (cohesion 0.00). Central symbols: `error`, `log`. Core file: `install.sh` (2 symbols). Documented purpose: Installer for Gopher 2.0 (server and client).

## Files

| File | Language | Layer | Symbols | Doc |
|------|----------|-------|---------|-----|
| `install.sh` | sh | utility | 2 | yes |

## Key Symbols

- `log` (function, `install.sh:9`)
- `error` (function, `install.sh:13`)

## Internal vs External Edges

- Internal resolved imports (EXTRACTED): 0
- Cross-boundary resolved imports (EXTRACTED): 0

## Connections

- [INFERRED] shares_context community 0 <-> 2 (strength 0.5): Inferred shared context (layer utility) with no import path between community 0 (root: tui) and community 2 (orphans).

## Risks

- No scoped security, taint, cycle, or layer risks.

## Open Questions

- What would break if the most connected file in orphans changed?
- Should orphans be split, given cohesion 0.00?

## Sources

- `install.sh`
