# Personal Access Tokens

Implementation of pillar 1 of Redmine Feature #43881,
["Strengthen API authentication"](https://www.redmine.org/issues/43881).

Base: tag `6.1.2` (Redmine 6.1.2.stable, Rails 7.2.3).

---

## The problem

Redmine's REST API is authenticated by a single API key per user. That key is one
row in the shared `tokens` table, and three lines of `app/models/token.rb` describe
everything the ticket complains about:

```ruby
add_action :api, max_instances: 1, validity_time: nil
```

- `max_instances: 1` — one key per user. Generating a new one destroys the old, so a
  user cannot give one credential to CI and a different one to a script.
- `validity_time: nil` — it never expires. A leaked key is valid until somebody
  notices and resets it.
- `Token#value` is stored in plaintext, so read access to the database is read/write
  access to the API as every user.

There is no record of when a key was last used, so an unused key is
indistinguishable from an active one and nobody can safely revoke anything.

## Approach

A new `personal_access_tokens` table and model, with authentication routed through a
single new seam so that all existing credentials keep working unchanged.

### Design decisions

| Decision | Choice | Why |
|---|---|---|
| Storage | New table, not the existing `tokens` | `tokens.value` is `limit: 40` with a unique index, and the table is shared with autologin/session/recovery/2FA tokens. A SHA-256 digest is 64 characters, so hashed storage needs a schema change regardless; a separate table avoids widening a column that five unrelated token kinds depend on. |
| Hashing | Plain SHA-256, unique index on the digest | The secret is 20 bytes of CSPRNG output, not a user-chosen password. Brute force is not the threat model, so bcrypt's work factor buys nothing — and because bcrypt salts per record, it would turn credential lookup into an O(n) scan of every token in the table. SHA-256 keeps lookup a single indexed equality match. |
| Format | `rmpat_` + 40 hex characters | The prefix makes tokens recognisable to secret-scanning tools, and lets a value be rejected as "not a PAT" before any database query. |
| Compatibility | PAT resolved first, legacy API key as fallback | Both live behind `User.find_by_api_credential`. A value without the prefix is rejected before any query is issued, so existing integrations follow the same code path as before and pay no extra lookup. |
| Expiry | Mandatory, capped by an admin setting | `personal_access_token_max_lifetime` (days, default 365, `0` = no limit). Validated at creation, enforced in the `active` scope at authentication time. |
| Management | Self-service page in *My account*, guarded by sudo mode | `reset_api_key` and `show_api_key` already require sudo mode, so minting a credential gets the same re-authentication as resetting one. Nothing about tokens is reachable from the administration panel, which keeps the feature squarely a user-owned credential. |

### Why not extend the OAuth2 provider

In note #12 of the ticket, core committer Holger Just suggests extending the
Doorkeeper-based OAuth2 provider from #24808 rather than adding a parallel token
model. That is a reasonable preference and worth stating plainly, because this
implementation does not follow it. Three things stood in the way:

1. **No self-service path.** Application registration is admin-only, and
   `authorization_code` is the only configured grant. A user needing a token for a
   cron job would need an admin to register an application first, then complete a
   browser redirect flow — so a non-interactive grant would have to be added anyway.
2. **Wrong transports.** `Doorkeeper.authenticate` reads only `Authorization: Bearer`
   and the `access_token` parameter. Redmine's existing clients send
   `X-Redmine-API-Key`, `?key=`, or the credential as the HTTP Basic username. Making
   OAuth tokens work with those needs a shim in `find_current_user` regardless.
3. **Missing metadata.** `oauth_access_tokens` has `expires_in`, `revoked_at` and
   `scopes`, but no user-visible name, no last-used tracking and no admin
   max-lifetime policy — all of which become extra columns or a side table.

Together that is three unrelated changes to the OAuth surface in order to ship one
feature. Given the time budget, a self-contained model was the smaller and more
reviewable change. If core prefers the Doorkeeper route, the authentication seam
(`User.find_by_api_credential`) is the only integration point that would need to
change.

---

## How it works

**Creation.** `PersonalAccessToken.build_with_secret(user, attributes)` generates
`rmpat_` + `SecureRandom.hex(20)`, stores only `Digest::SHA256.hexdigest(secret)`,
and returns the record together with the plaintext. The plaintext is never
persisted and cannot be recovered — it exists only in that return value, to be shown
to the user once.

**Authentication.** `ApplicationController#find_current_user` is the single
chokepoint for all three API transports. Both of its credential lookups now call
`User.find_by_api_credential`, which tries a PAT and falls back to the legacy key:

```ruby
def self.find_by_api_credential(key)
  PersonalAccessToken.find_active_user(key) || find_by_api_key(key)
end
```

`find_active_user` returns `nil` unless the value carries the prefix, is found by
digest, is not expired (`active` scope), and belongs to an active user. On success it
records usage and returns the owner.

**Last-used tracking** is throttled to one write per hour, so authenticating an API
request does not cost a database write every time. The consequence is that
`last_used_on` is accurate to within an hour, which is the right resolution for
"is this token still in use?" and deliberately not an audit trail.

**Revocation** is `destroy`. There is no soft-delete: a destroyed token stops
authenticating on the next request.

**Self-service management.** `PersonalAccessTokensController` serves the token list,
the creation form and revocation at `my/personal_access_tokens`, linked from the
*My account* sidebar. `create` and `destroy` are wrapped in `require_sudo_mode`, the
same guard the existing `reset_api_key` and `show_api_key` actions use. The secret is
rendered once, inline in the `create` response, and is never written to the session or
the flash — that response is marked `no-store` so it does not linger in the browser
cache. `safe_attributes` restricts mass assignment to `name` and `expires_on`, so
`token_digest` cannot be set from request parameters. A user only ever sees and revokes
their own tokens: every lookup is scoped through `User.current.personal_access_tokens`,
so another user's id yields a 404 rather than an authorization error. The whole section
returns 404 when the REST API is disabled, since the credential would have nothing to
authenticate against.

**Administration.** `personal_access_token_max_lifetime` is editable under
*Administration → Settings → API*, directly beneath the REST API switch it depends on.
The field is annotated in the interface because `0` meaning "no limit" is not
inferable from the input itself. The cap is applied when a token is created and is
deliberately not retroactive, so lowering it does not silently invalidate credentials
that are already in use.

## Security properties and limits

- **A PAT is not subject to two-factor authentication.** This is deliberate and
  matches the existing behaviour of the legacy API key. A token *is* a credential;
  a second factor applies to interactive sign-in, not to a non-interactive one that
  the user explicitly minted. Mandatory expiry, revocation, and last-used visibility
  are the mitigations, and they are what the ticket actually asks for. This is pinned
  by a named test so the behaviour is a decision rather than an accident.
- **No scopes yet.** Every token carries the full permissions of its owner. Pillar 2
  of the ticket (scoped permissions) is deferred — see below.
- **Credentials passed as `?key=` are no longer written to Redmine's log.** On
  6.1.2, `config.filter_parameters` was `[:password]` alone, so a credential supplied
  as a query parameter appeared in `production.log` in plaintext — a pre-existing
  problem that this feature would have made worse. `:key` is now filtered. This only
  protects Redmine's own log: a secret in a URL can still reach web server access
  logs, proxy logs, browser history and `Referer` headers, so the
  `X-Redmine-API-Key` header remains the better transport.
- **Digest lookup is not constant-time**, and does not need to be: it is an indexed
  equality match on a SHA-256 hash of high-entropy input, not a comparison against a
  user-supplied secret.

---

## What is done

- `personal_access_tokens` table and migration
- `PersonalAccessToken` model — multiple named tokens per user, mandatory expiry,
  SHA-256 digest storage, uniqueness of name per user, throttled last-used tracking
- Authentication on all three transports, with the legacy API key preserved
- Self-service UI in *My account* — list, create with the secret shown once, revoke;
  `create` and `destroy` guarded by sudo mode, hidden entirely when the REST API is off
- `personal_access_token_max_lifetime` setting, editable under
  *Administration → Settings → API*, with English labels throughout
- `:key` added to `config.filter_parameters`, so a credential passed as a request
  parameter is no longer written to the log in plaintext
- 46 tests: 21 unit, 13 functional, 12 integration

## What is deferred, and why

| Deferred | Reason |
|---|---|
| Scoped permissions (pillar 2) | Depends on the OAuth scope machinery (`User#oauth_scope`, the `Role#allowed_to?` intersection). Also inherits an open upstream defect, #44271, where issue attribute editing bypasses the scope intersection. |
| Audit logging (pillar 4) | Independent concern; Holger Just specifically asked for it as a separate patch. |
| Admin panel listing all users' tokens | The administrative *policy* — maximum lifetime — is implemented and editable. What is deferred is oversight: an admin cannot see or revoke another user's tokens. Useful for governance, not needed to demonstrate the mechanism, and it raises its own question of whether an admin should see credential metadata at all. |
| Legacy key migration/retirement | Existing plaintext keys could be converted to digests without invalidating them, since lookup is by digest. Intentionally not done — retiring the legacy key is a policy decision for core, not a side effect of this change. |
| Rate limiting (pillar 3) | Out of scope — already converged upstream on another contributor's patch. |

## Assumptions

- Backward compatibility is non-negotiable: existing API keys keep working on all
  three transports, and nothing in this change requires clients to migrate.
- A PAT authenticates the REST API only. Atom feed keys (`action='feeds'`) are
  untouched.
- The admin max-lifetime setting caps the expiry accepted at creation; it is not
  applied retroactively to tokens issued before the setting changed.
- Existing behaviour was pinned rather than altered: the `X-Redmine-Switch-User`
  admin impersonation header, the `must_change_password?` 403, and the 2FA rejection
  of username+password Basic auth all behave exactly as before.
- The upstream ticket carries a proposed patch covering similar ground for trunk.
  This implementation targets 6.1.2 and a narrower scope.

---

## How to run and verify

Setup (SQLite, from a clean checkout of this branch):

```bash
printf 'development:\n  adapter: sqlite3\n  database: db/redmine.sqlite3\n\ntest:\n  adapter: sqlite3\n  database: db/test.sqlite3\n' > config/database.yml
```

```bash
bundle install && bundle exec rake generate_secret_token && bundle exec rake db:migrate && REDMINE_LANG=en bundle exec rake redmine:load_default_data && RAILS_ENV=test bundle exec rake db:migrate
```

### Tests

```bash
bundle exec rails test test/unit/personal_access_token_test.rb test/functional/personal_access_tokens_controller_test.rb test/integration/api_test/personal_access_token_test.rb
```

On SQLite, run **one** test process at a time. Two concurrent `rails test` runs share
`db/test.sqlite3` and produce a large crop of `SQLite3::BusyException: database is
locked` errors that look exactly like real breakage but are not.

Full suite — `6.1.2` is fully green, so any red is attributable to this change:

```bash
bundle exec rails test
```

```bash
bundle exec rubocop app lib test
```

### By hand

```bash
bundle exec rails server
```

Enable the REST API under *Administration → Settings → API*. The **maximum personal
access token lifetime** field sits directly below it — leave it at 365, or set it to
`0` to allow any expiration date.

Then go to *My account*. The sidebar has a **Personal access tokens** link showing
how many are active. On that page, give a token a name and an expiration date and
create it: Redmine will ask you to confirm your password (sudo mode), then display
the secret **once**. Reloading the page does not show it again — only the digest was
stored. The same page lists the tokens with their creation, expiration and last-used
dates, and revokes any of them.

Copy the secret into `$SECRET`. All three transports accept it:

```bash
curl -H "X-Redmine-API-Key: $SECRET" http://localhost:3000/users/current.json
```

```bash
curl -u "$SECRET:X" http://localhost:3000/users/current.json
```

```bash
curl "http://localhost:3000/users/current.json?key=$SECRET"
```

Revoking the token from *My account* makes the same request return `401` on the next
call. Expiry cannot be demonstrated through the form, which rejects a past date, so
force it from the console instead:

```ruby
PersonalAccessToken.last.update_column(:expires_on, Date.today - 1)
```

That request now returns `401` too, while the user's legacy API key — still visible
under *My account* — continues to work.
