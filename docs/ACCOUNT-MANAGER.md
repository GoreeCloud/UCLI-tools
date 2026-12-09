# UCLI Account Manager — development contract

Status: offline routing foundation, not an authentication broker, credential store, release or deployment. Internal document revision: rev.4. Last edited: 2026-12-09T04:13:07-06:00.

## Required architecture

First-party tools and third-party adapters should support multiple user principals, account profiles, organizations, instances and environments when supported by the provider. A profile binds an owner, alias, provider, immutable expected principal, expected resource/account target, independent credential slot and operation allowlist. Owner and alias are explicit; no fallback to a global active profile. A role is not an account, a provider account is not necessarily a user, and a successful token probe does not establish target authorization.

Keep profile metadata in private per-OS-user storage with restrictive permissions, separate from secrets. A shared profile document is not an isolation boundary; this prototype does not enforce OS ownership, access controls, vault isolation, or user consent. Only synthetic fixtures are qualified initially. Never put a real token, password, key, session, private URL or vault item content in a manifest, argument, repository or receipt. Do not sync secrets. Metadata synchronization needs explicit privacy and conflict review.

## Implemented offline commands

From reviewed development source, use a private, independently reviewed JSON file and its independently obtained SHA-256 (not a digest supplied by an untrusted file author):

    python3 -B -m ucli accounts list PROFILES_JSON REVIEWED_SHA256
    python3 -B -m ucli accounts plan PROFILES_JSON REVIEWED_SHA256 owner-a work github identity-read

The first returns aggregate counts only; the second resolves one exact row position, manifest digest, provider and operation, not the identifiers or credential slot. Neither executes a provider command, reads a credential, writes anything, or grants authorization. Positional arguments may be visible in shell history; use non-sensitive labels. The owner argument is a selector, NOT an authenticated user. Invalid, duplicate, missing, mismatched or out-of-allowlist routes fail closed. No implicit default or switch. The manifest is bounded to 64 rows and 256 KiB, reusing the existing strict digest-bound reader. The digest is not a signature or proof of trust.

Synthetic example:

```json
{"schema_version":1,"profiles":[
  {"owner":"owner-a","alias":"work","provider":"github","principal_id":"101","target_id":"201","credential_slot":"slot-a","operations":["identity-read","repositories-read"]},
  {"owner":"owner-a","alias":"personal","provider":"github","principal_id":"102","target_id":"202","credential_slot":"slot-b","operations":["identity-read"]},
  {"owner":"owner-b","alias":"work","provider":"cloudflare","principal_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","credential_slot":"slot-c","operations":["pages-read"]},
  {"owner":"owner-b","alias":"personal","provider":"cloudflare","principal_id":"cccccccccccccccccccccccccccccccc","target_id":"dddddddddddddddddddddddddddddddd","credential_slot":"slot-d","operations":["account-read"]}
]}
```

GitHub IDs here denote expected numeric user and resource-owner IDs. For Cloudflare account-owned tokens, principal_id is the expected immutable token identifier (not the token value or a human user ID) and target_id is the account ID. Reusing one Cloudflare token identifier across distinct profiles is rejected. User-owned Cloudflare tokens require a separate future contract; they are not interchangeable. Credential slots are non-secret routing labels, never tokens or vault IDs. Supported operations are fixed, read-only intent labels; they are not executable capabilities.

## Cloudflare account-token exchange candidate

Provider references: [account-owned tokens](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/), [verify account token](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/verify/), [Pages list](https://developers.cloudflare.com/api/pages/methods/list/).

The internal cloudflare_account.exercise function resolves a digest-pinned exact profile, binds one synthetic fixture by its separate credential slot, verifies the expected token identifier and active validity at GET /accounts/{account_id}/tokens/verify, then reads page 1 of Pages projects (maximum ten) for the same account. Wrong token ID, disabled/expired/not-yet-valid token, malformed response, wrong route, duplicate token identity or unexpected page metadata fails closed. No second request follows a failed identity check. Responses are capped at 4 MiB after transport return; a concrete transport must independently enforce its own streaming byte/time bounds. Only a sample count and synthetic status are returned; no project content or identifiers. This is not a CLI command, public adapter, credential broker or live authorization mechanism. Synthetic callbacks are trusted test code and not a security boundary. No actual provider transport is installed. Reuse the existing gc-pages transport after independent review and explicit per-slot credential binding; do not migrate its current credential or assume a user token is account-owned. Require fixed origin, TLS, no redirects, deadline, strict response handling, least privilege, private owner-local enrollment and independent review before connecting. No inference of token scope from a successful read.

## GitHub immutable identity exchange candidate

The internal github_account.exercise resolves a pinned explicit GitHub identity-read route and binds a distinct synthetic transport fixture. It uses the fixed GET https://api.github.com/user response contract and accepts only a positive JSON integer user ID exactly matching the profile principal_id. Login labels can change and are not identity keys. Duplicate keys, nonfinite values, oversized responses, wrong numeric IDs, wrong selectors and disallowed operations are refused; outputs exclude identifiers, login names and credential slots. Concurrent synthetic fixtures exercise distinct account routes with no process or network activity. This does not verify the target_id, token scopes, repository authorization, actual credentials or OS-user isolation. Repository operations are not implemented. Reuse the existing bounded native gh runner in PR #33 after reconciliation and independent acceptance, using its existing private owner-local safeguards; no additional credential broker. Provider reference: https://docs.github.com/en/rest/users/users#get-the-authenticated-user.

## Next acceptance gates

- Reuse existing GitHub identity work (PR #33) and authentication preflight (PR #37); independently review their exact head and resolve conflicts. No duplicate token broker. Qualify per-profile process isolation, fixed executable/endpoint, expected immutable principal and resource owner, and refusal on identity mismatch. No global auth switch, inherited token fallback or arbitrary command bridge.
- Qualify gc-pages read-only profile adapter with separately scoped credentials and explicit account IDs. Verify real Cloudflare provider identity semantics and token scope before connecting. Never silently migrate or replace the existing single-account credential.
- Add explicit enrollment, metadata status, revoke and recovery workflows only after provider-specific and owner-local acceptance. Account removal and provider token revocation are separate operations; never infer authorization from a label. Test concurrent two-account calls, wrong-user/target denial, revoked/expired tokens, private logs, rollback, and no cross-user credential access. Test both authorized hosts using synthetic credentials first.
- MIPS: UI accessible explicit selector; Mesh scoped fixed synthetic status only until qualified; Identity authenticated OS/user and target authorization; Open Sync approved metadata only; Wardveil least privilege, isolation, provenance, refusal and auditing; GoreeShield private metadata, consent, retention and separation. No production or remote execution authorization.
- Independent review, exact-head CI, versioned release/signing and fleet acceptance before installation. No real credential is required to test the offline commands.
