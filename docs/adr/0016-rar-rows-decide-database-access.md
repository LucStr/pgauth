# RAR rows decide database access across levels

Status: amends [0007](0007-pgauth-decides-from-role-bindings.md), [0013](0013-authorization-details-narrow-to-tables.md) and [0015](0015-authorization-details-decide-not-scope.md).

Every level that limits a database token is written as the same RFC 9396 row, `{identifier, actions}`: role bindings, a per-client ceiling (`oidc.clientCeilings`), the owner's consent and a run's narrowing. An identifier is `*`, `<instance>/<db>/*` or `<instance>/<db>/<schema>/<table>` (one segment grammar, `[A-Za-z0-9_$-]+`, `.` also in the instance); actions are engine-neutral (`read`, `append`, `modify`, `remove`; `write` is all four) and `modify`/`remove` imply `read`, so an `UPDATE … WHERE` no longer needs a separate select. Inside a level the most specific identifier wins; bindings add up; levels intersect table by table. A token without the claim is `{"*": [read]}`, `[]` grants nothing, and any malformed row refuses the token. The model lives in `pkg/rar` with golden vectors (`pkg/rar/testdata/vectors.json`) so chauth, the identity service and Poseidon decide, and check run ⊆ consent (`Covers`), exactly as pgauth does; only the proxies map actions to SQL privileges. We chose one row shape over per-level formats because three regexes and two meanings of a row had already drifted, and the issuer could not check containment without re-implementing pgauth.

The previous shapes (`<instance>/<db>` consent rows, run rows with `tables`) are translated at parse until the issuer stops sending them: a run row's database reaches only its tables, capped by the same claim's other rows, as 0013 described.

## Consequences

- A database-wide result still maps to the `<db>_read` / `<db>_write` group roles, which cannot leave a table out. So a database's group grant drops to what every table named below it also keeps, rounded down to read or write: `{db/*: write, db/s/secret: []}` gives no database grant at all, and `{db/*: [read, append]}` gives read. This under-grant is deliberate; the fix, a schema or per-table grant set read from the catalog, is a later change.
- A schema wildcard (`<instance>/<db>/<schema>/*`) is rejected in v1; the algebra already handles any wildcard depth, so adding it is a parser change.
- The connector asks with `resource` and rows only; `oidc.scopes` stays in discovery until the issuer stops accepting `postgres:*`.
