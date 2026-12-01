# Authorization details decide, not scope

Status: supersedes [0006](0006-agents-capped-by-scope.md); amends [0013](0013-authorization-details-narrow-to-tables.md).

A token's access is its role bindings narrowed by its authorization details; its OAuth scope decides nothing. The scope cap duplicated what consent rows already say (a read row caps at read), so a refusal could come from either and the issuer had to keep both in step. Scopes stay in `oidc.scopes` only so the connector can ask an issuer that picks the audience from them. A token without the claim gets read at most, which keeps a person's direct login read-only unless they ask for write, and a client listed in `requireDetailsClients` cannot omit the claim at all. The connector asks for one `*` consent row (read, or write with `--write`) and keys its stored refresh token by those rows, since a refresh keeps the grant's rows.
