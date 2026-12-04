# pgauth

Scoped access to Rapidata's Postgres databases: who may read or write which database, decided and enforced by pgauth from role bindings.

## Language

**Database grant**:
The right to read or write one Postgres database or a whole instance, written as a grant of a `PgRole`. Any account can be bound to one, not only staff.
_Avoid_: permission, access right, ACL

**Built-in role**:
A `PgRole` pgauth provides without YAML: `pg-admin` (write everywhere), `pg-reader` (read everywhere) and the generated `<instance>.<db>.read|write` for every configured database.
_Avoid_: default role, system role

**Role binding**:
A `PgRoleBinding` that gives one `PgRole`'s database grants to users and groups named in the token.
_Avoid_: assignment, membership

**Database scope**:
The OAuth scope `postgres:read` or `postgres:write` older connectors ask the issuer for. pgauth decides nothing from it, and the connector no longer sends it; authorization details do.
_Avoid_: agent ceiling, agent limit

**Database token**:
A short-lived token for the Postgres audience that proves who the holder is (user and groups) and carries authorization details that narrow the role bindings; without them it reads at most.
_Avoid_: JWT, access token, credential

**Authorization details**:
Rows in a database token that narrow access below the role bindings, never above: consent rows, and table intent for one run.
_Avoid_: RAR, permissions claim, token grants

**Row**:
One `{identifier, actions}` entry: actions (read, append, modify, remove) on `*`, a database wildcard or one table. Every level is a set of rows, and inside one the most specific identifier wins.
_Avoid_: rule, permission, grant

**Level**:
One set of rows access is intersected over: the bindings, the client ceiling, the owner's consent, a run's narrowing.
_Avoid_: layer, tier

**Client ceiling**:
The rows `oidc.clientCeilings` sets for one OAuth client; its tokens never reach past them.
_Avoid_: max level, client scope

**Consent row**:
A row a person chose for their agents, typically read or write on `*` or on one database.
_Avoid_: override, database scope

**Table intent**:
The table rows a run declares; a database it names that way reaches only those tables.
_Avoid_: table scope, run scope, table grant

**Table group**:
A group role that carries one verb on one table, shared by every temporary role that needs it and never dropped.
_Avoid_: table role, per-table grant

**pgauth**:
The proxy that accepts a database token as a Postgres password and connects on the holder's behalf.
_Avoid_: pg-gate, proxy, gateway

**Temporary role**:
A Postgres login pgauth creates for one holder and set of rights, and drops when the holder's last connection closes.
_Avoid_: temp user, ephemeral user, dynamic credential

**Self-test**:
The check that gates an instance's readiness: pgauth creates a temporary role joined to every group role, logs in as it to every served database and drops it, at startup and every `selfTestInterval`.
_Avoid_: health check, probe, smoke test

**Group role**:
A Postgres role, one per database and level, that carries the actual table privileges a temporary role joins.
_Avoid_: db role, permission role

**Gate check**:
The one moment access is decided: when a connection opens. An open connection is not re-checked.
_Avoid_: session check, re-validation

**Connector**:
The local program a person runs (`pgauth connect`) that logs them in through the browser and lets any Postgres client reach pgauth through `localhost`.
_Avoid_: helper, CLI, local proxy

**Environment**:
One pgauth deployment a connector reaches, such as prod or test, with its own server and token source. It is the first segment of a database address.
_Avoid_: profile, context, cluster

**Database address**:
The database name a client asks the connector for: `<env>/<db>` or `<env>/<instance>/<db>`. There is no default environment.
_Avoid_: DSN, connection name

**Instance**:
One Postgres server pgauth can reach, such as the main Cloud SQL or the bidder cluster's Postgres. Database names are only unique within an instance.
_Avoid_: server, cluster, host
