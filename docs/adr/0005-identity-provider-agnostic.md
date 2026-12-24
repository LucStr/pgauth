# pgauth knows nothing about one deployment or its authorization service

Status: amended by [0007](0007-pgauth-decides-from-role-bindings.md): access is decided in pgauth from role bindings.

pgauth is meant to be open-sourced, so it trusts any OIDC issuer: issuer, audience, the claim that lists roles, and an allowlist are configuration. Deciding who gets which roles (an authorization service such as OpenFGA, the identity service, a ceiling for agents) stays in the deployment's own services, the same split ClickHouse Cloud makes with its configurable roles claim.
