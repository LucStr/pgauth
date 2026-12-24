# Agents are capped by OAuth scope, not by an OpenFGA agent ceiling

Status: superseded by [0015](0015-authorization-details-decide-not-scope.md). Previously amended by [0007](0007-pgauth-decides-from-role-bindings.md): the scope still caps agents, applied by pgauth after the role bindings; there is no OpenFGA model. Amended by [0013](0013-authorization-details-narrow-to-tables.md): authorization details can narrow an agent further, per database and per table.

Postgres follows the model of the first deployment's API: an agent's token is its owner's grant narrowed to `postgres:read` by a token exchange, and `postgres:write` is only issued inside an approved write run. The OpenFGA model therefore has only `reader`/`writer`, unlike ClickHouse's per-database agent ceiling, so an agent can read everything its owner can read.
