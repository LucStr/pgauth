# RAR rows decide database access across levels

Status: amends [0007](0007-pgauth-decides-from-role-bindings.md), [0013](0013-authorization-details-narrow-to-tables.md) and [0015](0015-authorization-details-decide-not-scope.md).

Every level that limits a database token is written as the same RFC 9396 row, `{identifier, actions}`: role bindings, a client's ceiling, the owner's consent and a run's narrowing. The issuer applies the client, consent and run levels when it issues the token; pgauth intersects only its bindings with the token. An identifier is `*`, `<instance>/<db>/*` or `<instance>/<db>/<schema>/<table>` (one segment grammar, `[A-Za-z0-9_$-]+`, `.` also in the instance); actions are engine-neutral (`read`, `append`, `modify`, `remove`; `write` is all four) and `modify`/`remove` imply `read`, so an `UPDATE … WHERE` no longer needs a separate select. Inside a level the most specific identifier wins; bindings add up; levels intersect table by table. A token without the claim is `{"*": [read]}`, `[]` grants nothing, and any malformed row refuses the token. The model lives in `pkg/rar` with golden vectors (`pkg/rar/testdata/vectors.json`) so chauth, the identity service and the agent platform decide, and check run ⊆ consent (`Covers`), exactly as pgauth does; only the proxies map actions to SQL privileges. We chose one row shape over per-level formats because three regexes and two meanings of a row had already drifted, and the issuer could not check containment without re-implementing pgauth.

No previous shape survives: `<instance>/<db>` rows, `tables` × SQL verbs and `PgRole` level grants are refused, so one vocabulary is all a reader of any level has to know.

## Consequences

- A database-wide result still maps to the `<db>_read` / `<db>_write` group roles, which cannot leave a table out. So a database's group grant drops to what every table named below it also keeps, rounded down to read or write: `{db/*: write, db/s/secret: []}` gives no database grant at all, and `{db/*: [read, append]}` gives read. This under-grant is deliberate; the fix, a schema or per-table grant set read from the catalog, is a later change.
- A schema wildcard (`<instance>/<db>/<schema>/*`) is rejected in v1; the algebra already handles any wildcard depth, so adding it is a parser change.
- The connector asks with `resource`, the rows and the scope `openid offline_access groups email`, which the issuer must accept for its client; `oidc.scopes` is gone. The issuer must send the new rows before pgauth deploys.
- Every row in the claim, of any type, may carry only `type`, `locations`, `identifier` and `actions`: the issuer must not put other resources' rows with extra RFC 9396 fields into a database token.
