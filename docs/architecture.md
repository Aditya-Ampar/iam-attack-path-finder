# Architecture

```mermaid
flowchart LR
  A[AWS account] -->|GetAccountAuthorizationDetails + MFA/EC2 context| B[collector.py]
  B --> C[(snapshot.json)]
  C --> D[parser.py / models.py]
  D --> E[evaluator.py]
  E --> F[graph.py]
  T[(techniques.yaml)] --> G
  F --> G[techniques/ detectors]
  G --> H[pathfinder.py]
  H --> I[scoring.py]
  I --> J[engine.py findings]
  T --> J
  J --> K[report.py: JSON / Markdown / graph.json]
  K --> L[viewer/index.html]
```

Only `collector.py` touches AWS. Everything right of `snapshot.json` is pure Python on a file.

## Modules

| Module | Does |
|---|---|
| `collector.py` | Paginated `GetAccountAuthorizationDetails`; adds `Context` (MFA users, internet-facing roles). Read-only |
| `models.py` | `Principal`, `Policy`, `Statement`, `TrustStatement`, `Context`, `Snapshot`; wildcard matcher |
| `parser.py` | Snapshot JSON to models. Handles string-or-list fields and URL-encoded policy documents |
| `evaluator.py` | "Can P do A on R?" with wildcards and explicit-Deny handling; `is_admin` |
| `graph.py` | `networkx.DiGraph`; every edge holds a list of `steps` (one per relationship) |
| `techniques/` | One detector per technique; each adds `CAN_ASSUME` or `ESCALATES_TO` edges |
| `pathfinder.py` | For each non-admin principal: shortest path to `ADMIN` plus alternatives (cutoff 4) |
| `scoring.py` | Explainable score and severity band |
| `engine.py` | Pipeline: snapshot to a findings dict |
| `report.py` | JSON, Markdown, `graph.json` |
| `cloudtrail_scan.py` | Stretch: match a CloudTrail export against the mapped events |

## Evaluator

Statements from inline, attached-managed and (for users) group policies are combined. A statement
matches when its `Action`/`NotAction` and `Resource`/`NotResource` match. An unconditional explicit
`Deny` wins over any `Allow`. A statement with a `Condition` is flagged `conditional`: a conditional
`Allow` is reported (marked), a conditional `Deny` does not block.

## Graph

Nodes: `user:<n>`, `role:<n>`, `group:<n>`, `ADMIN`. Edges: `MEMBER_OF`, `CAN_ASSUME`,
`ESCALATES_TO`, `IS_ADMIN`. A principal that is effectively `*:*` on `*` gets an `IS_ADMIN` edge.
Admin principals are not used as sources of technique edges. `IS_ADMIN` is not an attacker action,
so it is not counted as a hop.

## Walk-through of P3

1. `role:rpcchat-instance-role → role:backup-role` (`CAN_ASSUME`): `backup-role`'s trust policy names the instance role's ARN, and the instance role's inline policy allows `sts:AssumeRole` on it.
2. `role:backup-role → role:ops-admin` (`CAN_ASSUME`): `ops-admin`'s trust names `backup-role`; `backup-role` allows `sts:AssumeRole` on it.
3. `role:ops-admin → ADMIN` (`IS_ADMIN`): AdministratorAccess is attached.
Two attacker actions, so ease = 0.75.
