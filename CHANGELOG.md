# Changelog

## v0.13.0

- Breaking for rules files with YAML aliases: every action, name and field must be written in place, so that a rule means what a reviewer reads. A field given twice (also what a missing `---` between two objects gives) is refused too. Run `pgauth lint` on your rules before upgrading: a running serve keeps its last valid rules, but one that starts on refused rules is not ready.
- Upgrade: restart `pgauth connect`, or run `pgauth service install` with the `--config` you used before, right after upgrading. An older one shares the keychain entry and can overwrite a newer login.
- Fix: the keychain decides which login `pgauth connect` uses. An `env login` or `ls` in another process no longer breaks a running connector, and an `env remove` there now ends its login; either applies when the current access token runs out. A token that could not be saved still lives in memory only; if the keychain opens later and holds another login, `connect` asks for a new one.
- Fix: an issuer that sends no `expires_in` no longer costs a refresh per connection; the token's own `exp` counts.
- Fix: only the issuer's `invalid_grant` asks for a new login. Any other failed refresh is reported as a connection error (`08001`) and opens no browser. With the v0.4 single-server format there is no `env login` to repair a login that keeps failing: switch with `pgauth env add`, and give each entry under `listeners` an `env` instead of an `instance`. An explicit login never falls back to the stored one, and a callback that belongs to another login no longer ends it.
- Breaking for issuers on plain http: the issuer, its login and token addresses and its key set must use `https://`, except on a loopback address. Before upgrading check serve's `oidc.issuer`, the `jwks_uri` the issuer publishes, and `token.issuer` in `connect.yaml`, where one such environment stops them all.
- Fix: the connector refuses a discovery document of another issuer, and a token request follows no redirect.
- Fix: serve gives up on a silent issuer after 15 s and asks again, instead of waiting forever at the start or when a token needs the issuer's keys.
- Fix: `pgauth service install` restarts a service that already runs, which cuts its open connections after 5 s on Linux, and `service uninstall` reports a service it cannot stop instead of removing its file. If an earlier uninstall left the service running, run `service install`, then `service uninstall`.

## v0.12.0

- Temporary roles name their person: `pgauth_<person>_<sub8>_<nonce><rand6>`, for example `pgauth_mari_1b9d6bcd_k3v7qpm2xw4c`, where `<person>` is the user name before the `@`. Without a usable user name the old shape `pgauth_<sub8>_<nonce><rand6>` stays. Anything that parses the role name after `rolePrefix` needs to expect the extra part.

## v0.11.0

- Audit: every spliced connection writes a `disconnect` line when it closes (`sub`, `user`, `client_id`, `instance`, `db`, `role`, `reason`, `duration_ms`, `bytes_in`, `bytes_out`), and each temporary role a `role created` line (`role`, `sub`, `user`, `client_id`) and a `role dropped` line (`role`, `reason`: `last connection closed` or `sweep: …`). Self-test roles are not logged.

## v0.10.0

Breaking: one row shape on every level, no old shapes accepted.

- **RAR rows decide access across levels** ([ADR 0016](docs/adr/0016-rar-rows-decide-database-access.md)). Bindings and the token's `authorization_details` are both rows `{identifier, actions}`, intersected table by table. Identifiers are `*`, `<instance>/<db>/*` or `<instance>/<db>/<schema>/<table>`; actions are `read`, `append`, `modify`, `remove` (`write` = all four; `modify`/`remove` imply `read`). A database row can sit next to table rows: `{order/*: read, order/public/jobs: modify}` joins `<db>_read` plus a table group. A database grant drops to what every table named below it keeps (group roles cannot leave a table out).
- New importable package `github.com/LucStr/pgauth/pkg/rar` (Parse, Resolve, Union, Covers, Compile) with golden vectors in `pkg/rar/testdata/vectors.json`, shared with chauth and the issuer.
- `PgRole` is `spec.rows: [{identifier, actions}]`; `spec.grants` (`level: read|write`) is gone.
- Token rows: `<instance>/<db>` identifiers and `tables`/`verbs` are refused, as are repeated or mixed-case actions, duplicate identifiers and more than 64 rows. Instance and database names must match the row grammar (`[A-Za-z0-9_$-]+`, `.` also in instance names).
- `oidc.scopes` and discovery's `scopes` are gone. `pgauth env add` asks for `openid offline_access groups email` plus the rows.

Upgrading, in this order: the issuer sends the new rows (v0.9.0 refuses all but `*` rows, so non-`*` tokens fail until the next step), then the RBAC files, config and v0.10.0 roll out together (v0.10.0 refuses old-shape tokens until they expire, and a config with `oidc.scopes` does not load). Rewrite every `PgRole` from `grants` to `rows` (`{instance: i, database: d, level: l}` → `{identifier: i/d/*, actions: [l]}`; `database: "*"` → one row per database of that instance, and a database added later needs its own row; `*` would also cover other instances) and drop `oidc.scopes` from the config. Connectors: `pgauth env add <env> <host> --force` (with `--write` if you had it), then restart `pgauth connect` / the service; the first connection logs in again.

## v0.9.1

- Fix: on a host without an unlocked keychain (a headless Linux VM without Secret Service), `pgauth env login` lost the refresh token and `pgauth connect` was not logged in. `pgauth connect` now starts serving, then logs in for every browser environment without a usable refresh token, keychain or not (one browser login at a time; a failed one is retried by the next connection), keeps the token in memory (never on disk) and warns once that you will log in again when it restarts. `pgauth env login`, `env add` and `ls` there still work and warn once that the token is lost when the command exits and `pgauth connect` logs in itself.

## v0.9.0

- **Authorization details decide, not scope** ([ADR 0015](docs/adr/0015-authorization-details-decide-not-scope.md)). Access is the role bindings narrowed by the token's `authorization_details`; the `scope` claim is no longer read, and a token without `postgres:read`/`postgres:write` is no longer refused. A token without the claim gets read at most (before: up to its scope). The connect record and span drop `scope_cap`.
- `pgauth env add` stores a `*` consent row (`authorizationDetails`, read or write with `--write`) and sends it as `authorization_details` at login; it still asks for the matching scope. Discovery adds `details_type`.

Upgrading: write through a token without the claim stops. Re-run `pgauth env add <env> --force --write` (environments without `authorizationDetails` log a warning and read only); the new login prompts once because the stored refresh token is keyed by the rows. Once every connector is on v0.9.0, add `pgauth-cli` to `requireDetailsClients`.

## v0.8.0

- **Readiness proves the temporary-role path.** An instance is ready only after a self-test: create a temporary role the way real ones are made, in every group the instance can hand out (`<db>_read` and `<db>_write` of every served database, plus `statsRole`), log in as it to every served database, drop it. It runs at startup and every `selfTestInterval` (10m). Once ready, an instance turns not ready only after 3 failed checks in a row and is ready again after one pass, logging each change once with the failed step and Postgres's error. Metrics `pgauth.selftest.ok`, `pgauth.selftest.time` and `pgauth.selftest.runs`. Before, readiness was the issuer login plus the startup sweep, so a failing `CREATE ROLE` stayed green.

Upgrading: the issuer needs `ADMIN` on both groups of every served database and on `statsRole`, and every group needs `CONNECT` (directly or through `PUBLIC`) on its database, or the instance never becomes ready and the log names the step. v0.7.1 rejects the new `selfTestInterval` key, so leave it unset until no v0.7.1 pod reads the config.

## v0.7.1

- `oidc.requireDetailsClients`: tokens from these clients (`client_id`/`azp`) must carry `authorization_details`, or they are refused. Default empty.
- A connection with table intent ends at the token's `exp` instead of `maxConnectionAge`.
- README: what a table-intent role still gets through `PUBLIC` (function `EXECUTE`, `PUBLIC` table grants, `TEMP`) and how to revoke it.

## v0.7.0

- **Authorization details** (RFC 9396, [ADR 0013](docs/adr/0013-authorization-details-narrow-to-tables.md)). Rows of type `oidc.detailsType` (default `postgres`) in a token's `authorization_details` narrow the bindings and scope cap: `actions` per `*` or `<instance>/<db>` (most specific wins), and `tables` (`<schema>.<table>` × select/insert/update/delete), after which that database reaches only those tables through lazily created group roles `pgauth_t_<hash16>` keyed by table OID (insert also gets the table's owned sequences; table intent does not join `statsRole`). A table verb is refused unless `<db>_read` (select) or `<db>_write` already holds it, and only tables (plain or partitioned) without row-level security can be named. Claim keys must match exactly and appear once (encoding/json would fold case and let duplicates win). Unknown fields, another location than the audience or a malformed row refuse the token. Tokens without the claim behave as in v0.6.0.
- **Issuer grants for table intent:** the issuer needs table, schema and sequence privileges (and, under the CONNECT hardening, database CONNECT) `WITH GRANT OPTION`, and `<db>_write` needs `USAGE` on sequences for inserts (see README, Preparing an instance); without them only tokens with table intent are refused.
- New `GET /v1/tables?db=<instance>/<db>` (bearer): tables `<db>_read` can select, with estimated row counts. `GET /v1/access` applies authorization details.
- The connect record and span carry `tables`.

## v0.6.0

Security release from an audit of v0.5.1–v0.5.2. Upgrading drops the previous version's temporary roles on the first sweep, ending their sessions.

- **Revocation bypass fixed.** A temporary role could set its own password and log in to Postgres directly, then outlive its last pgauth connection (the drop skipped roles with sessions), or make itself undroppable with a large object or default privileges. Removal is now `NOLOGIN` → revoke groups → terminate every session → `DROP ROLE`; a role that cannot be dropped stays without login or rights, logged and counted in `pgauth.roles.drop_failed`. Reusing a role resets its password.
- **Roles belong to one process** (ADR 0012): names and comments carry a per-process nonce held as an advisory lock; cross-pod reuse and the HMAC-derived role passwords are gone. The sweep runs every `sweepInterval` (1m) and removes roles of dead owners and roles older than 1.5 × `maxConnectionAge` + 10m. `sweepMinAge` is ignored.
- **Caps.** Temporary roles get `CONNECTION LIMIT roleConnectionLimit` (20) and `VALID UNTIL` token expiry + 5m; `maxConnectionsPerUser` (50) caps one subject's connections (`53300 too many connections`).
- **Pre-auth memory.** Messages before authentication are capped at 64 KiB (an unauthenticated 300 MiB password message grew RSS by 300 MiB).
- **`requireScram`** (per instance, default true): pgauth refuses any upstream password method but SCRAM-SHA-256 before sending a password, so a spoofed server cannot collect the issuer's password. Instances whose issuer password is stored as MD5 must reset it (or set `requireScram: false`).
- New per-instance `statsRole` (optional): every temporary role on that instance also joins it, e.g. a role with `pg_read_all_stats` for query statistics. The issuer needs ADMIN on it. The temporary role's name hash now also covers its group roles, so turning it on never reuses a role created without it.

## v0.5.2

- `pgauth serve` takes `accessHelp`, appended on one line to every no-binding denial: `no access to <instance>/<db> for <user>: no binding grants it. <accessHelp>`. Discovery publishes it as `access_help`.
- `pgauth connect` passes serve's denial through unchanged on every port (it no longer rewrites it), and `pgauth ls` prints the access help for an environment where nothing is reachable.

## v0.5.1

- `pgauth connect` looks up `<env>/<db>` with a 3 s timeout, keeps the last discovery per environment on disk (user cache directory, else next to the config) and uses it while the API is down. With no answer at all, the error says what to do: `pgauth api <url> unreachable (<cause>); use <env>/<instance>/<db> to connect without it`.

## v0.5.0

- `pgauth connect` reaches several pgauth deployments as `environments` in `connect.yaml`; the database name is the address (`<env>/<db>` or `<env>/<instance>/<db>`, no default environment). Tokens come from a browser login (keychain per environment) or a `file` re-read on every connection; token problems fail only that connection with `FATAL 28000` and the status file's text, never the connector. Missing grants read `no access to <env>/<db>: no binding grants it`. `--config` / `$PGAUTH_CONFIG` pick the config.
- New commands: `pgauth ls [env]`, `pgauth env add|list|remove|login`, `pgauth service install|uninstall`.
- Opt-in IDE ports: `listeners: [{listen, env}]` (`env add --ide-port`) resolve bare names inside one environment, for IDEs that browse `pg_database`; the main port keeps refusing bare names.
- **Deprecated:** the v0.4 connect.yaml (top-level `server`/`issuer`/`listeners`) still loads with a warning and is removed in v0.6.
- `pgauth serve` has an HTTPS listener (`http.listen`, Postgres certificate) with `GET /.well-known/pgauth` (discovery, new `discovery.cliClientId` / `discovery.postgres`) and `GET /v1/access` (the token's databases and levels).

## v0.4.1

- A rules file with no `PgRole` or `PgRoleBinding` (empty or only comments) is invalid, in `pgauth lint` and at runtime: a file read empty mid-write no longer replaces the live set with zero bindings. Delete a file instead of emptying it.
- Reloads wait for two identical reads 100 ms apart before loading a change, so a file edited in place is not loaded half-written.
- `pgauth serve` exports its logs over OTLP (slog bridged to OpenTelemetry logs) next to traces and metrics, with the same `OTEL_EXPORTER_OTLP_*` settings and `service.name`; `OTEL_LOGS_EXPORTER=none` turns it off. Stdout JSON stays. The connect record carries its span's trace and span ids. `pgauth connect` still logs text to stderr only.

## v0.4.0

- `pgauth connect` takes `listeners`, one local port per instance: a bare database name on an instance listener becomes `<instance>/<db>`, so IDEs such as DataGrip and Rider can browse an instance as one data source. All listeners share one login. The top-level `listen` keeps working unchanged; `--instance` gives `--listen` an instance. Each connection logs its database, e.g. `order → cloudsql-main/order`. `pgauth serve` is unchanged.

## v0.3.2

- The connect log line and span carry `granted` (the level from the bindings, before the scope cap) next to `level` (effective), so the audit shows when a scope reduced write to read.

## v0.3.1

- `User` subjects match the username claim ignoring case (`oidc.usernameCaseInsensitive`, default true), since issuers keep an email's stored casing. `pgauth lint` warns about uppercase `User` names only when the option is false.
- The groups claim may be a single string as well as an array; a string is one group.
- `pgauth connect` redirects to a fixed `http://127.0.0.1:8250/callback` for issuers that need an exact redirect URI. `--callback-port` / `callbackPort` changes it; 0 restores the random port.

## v0.3.0

pgauth now decides access itself from Kubernetes-style role bindings ([ADR 0007](docs/adr/0007-pgauth-decides-from-role-bindings.md)).

**Breaking**
- The `postgres:roles` claim is no longer read. Remove `oidc.rolesClaim` and `groups` from the config; strict parsing rejects both.
- `rbac.dir` is required: access comes from `PgRole` / `PgRoleBinding` YAML (`apiVersion: pgauth.dev/v1alpha1`) in it. With no binding nobody connects.
- A token needs the `postgres:read` or `postgres:write` scope (`oidc.scopes`); read caps the level at read.
- `/readyz` stays 503 until a valid set of access rules has loaded.

**Added**
- `oidc.usernameClaim` (default `email`), `oidc.groupsClaim` (default `groups`), `oidc.groupsPrefix`.
- Built-in roles `pg-admin`, `pg-reader` and `<instance>.<db>.read|write`.
- Reload on change with last-valid-wins, metrics `pgauth.rbac.loads` and `pgauth.rbac.rejected`, and rejection details on `/readyz`.
- `pgauth lint [--config <file>] <dir>` for CI; it warns about `User` names with uppercase letters.
- `groupRoles` (defaults `{db}_read` / `{db}_write`) names the Postgres group role per level; write joins both.
- The connect span and log carry `user`, `groups`, `bindings`, `level` and `scope_cap` instead of `roles`.

## v0.2.0

- `pgauth connect`: browser login with PKCE, refresh token in the OS keychain, localhost forwarding. Release binaries for macOS and Linux.

## v0.1.0

- `pgauth serve`: TLS Postgres proxy with temporary roles, gate check at connect, sweep, multi-replica safe role lifecycle.
