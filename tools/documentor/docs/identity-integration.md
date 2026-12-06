# Documentor Identity integration acceptance

Status: non-networked candidate, not a production OAuth resource server. No token
issuance, secret store, provider provisioning, or external endpoint is introduced.
The existing Authentik and GoreeCloud Mesh remain the intended authorities.

## Verified blockers

Read-only inspection of the installed Authentik 2026.8.7 source and model counts
on 2026-12-02:

- Zero configured OAuth2 providers and applications.
- The introspection view looks up both AccessToken and RefreshToken, copies
  IDToken claims, removes cnf and adds active, scope and client_id. Raw
  introspection is therefore insufficient to establish access-token class or
  absence of sender constraint. Do not infer either from active=true.
- id_token.py sets the audience to provider.client_id. Token exchange supports
  provider client IDs/application identifiers as audiences and explicitly rejects
  resource indicators in its RFC 8693 exchange handler. End-to-end authorization
  code resource binding has not been qualified. Never substitute the client ID
  for the resource URI in the resource-server gate.
- Mesh universal MCP PR #61 remains draft. The Identity repository is absent
  from the currently authorized account's repository listing; historical
  repository links must not be treated as a deployable implementation.

Sources: installed image source (authentik/providers/oauth2/views/introspection.py,
id_token.py, token/token_exchange.py), authenticated read-only model counts,
GitHub PR status. Upstream references:
https://docs.goauthentik.io/add-secure-apps/providers/oauth2/
https://docs.goauthentik.io/add-secure-apps/providers/oauth2/token_exchange/
https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization

## Candidate integration boundary

The internal IdentityGate consumes a trusted, per-request Identity adapter
result. It is deliberately not connected to the HTTP preview. The adapter
must independently validate the token's active status, access-token class,
sender constraint, issuer, exact resource audience, subject, client identity,
expiry and read scope. token_use=access and sender_constrained=false are
normalized attestations by that trusted adapter, not standard introspection
response fields or claims provided by an agent. Raw Authentik introspection
does not satisfy this contract. No token or token claims may be logged.

The candidate requires exact owner file permission, Mesh routing/policy,
GoreeShield disclosure/consent permission and Wardveil security permission.
Each callback must return the literal boolean true. Missing, failing, revoked
or indeterminate decisions deny access. Identity is re-evaluated on each
invocation; token expiry is checked again after policy evaluation. No remote
mutation, history or cloud operations are exposed by this candidate.
Protected resource metadata can be generated from explicit HTTPS configuration
for a future transport. Do not publish it before the transport and authority
are qualified.

## Required acceptance before optional remote production deployment (not completed)

1. Reconcile the existing Identity source authority; preserve current production
   configuration. Use an isolated Authentik staging environment and a dedicated
   provider/application with narrowly approved client registration, PKCE S256,
   short-lived access tokens and explicit owner policy.
2. Prove actual resource-bound token issuance (including resource indicators),
   distinguish access vs refresh/ID tokens and sender-constrained tokens; if
   the current provider cannot satisfy the contract, extend the authoritative
   Identity implementation rather than weaken resource checks.
3. Qualify the trusted Identity adapter including TLS, timeouts, provider
   authentication, revocation and token redaction. Never send bearer tokens
   through to OpenCloud.
4. Wire reviewed Mesh, owner, GoreeShield and Wardveil decisions and test the
   authenticated transport with no public exposure; verify metadata and
   authentication challenges, expiry, revocation and cross-client denial.
5. If a provider-specific connector is later pursued, test that client with
   synthetic content and explicit grants before use. ChatGPT and Claude
   connectivity is not required for the owner-local Stable release (founder
   decision, December 2, 2026). No shared long-lived token or bypass.

The synthetic candidate tests do not establish live OAuth integration or full
MIPS acceptance. The existing loopback preview stays unchanged and must not
be proxied or exposed.
