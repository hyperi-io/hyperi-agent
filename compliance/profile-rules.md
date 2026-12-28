# What a profile may hold

A profile says what passes on each of `versions`, `ciphers`, `groups`, `signatures` and `certificates`. A reader that sees no certificate gives no result for `certificates`.

```yaml
schema: 1
name: site-web
version: "2027.1"
extends: cnsa2
groups:
  allow: x25519
  until:
    - { name: secp256r1, date: "2033-12-31" }
```

This adds `x25519` to `cnsa2` and lets `secp256r1` pass until its date. What the base says of `MLKEM1024` still holds.

## What passes

- `allow` passes. `until` passes with a warning up to and including its date in UTC, then fails.
- `require` has to be there. With `from` its absence is a warning before that date.
- A name in `require` passes with no need to be in `allow`. An `until` date on the same name still ends it.
- Any other known name fails. A known name is in `names.yaml` or in the profile's own `names`, or is the size of an RSA key. One that isn't known is `unrecognized`.
- A name that a record cut ends in `?`. Whole values are compared and hashed. Only what a record shows is cut.

## Names

- A name is any spelling in `names.yaml` or a code point. Case is ignored. `-`, `_`, `.` and a space are the same.
- A profile's own `names` adds an algorithm this release doesn't know, on any axis. A cipher suite's name and its other spellings need a dash or an underscore. They can't have a `+` or start with `TLSv`.
- A spelling `names.yaml` has keeps its meaning there, whatever a profile's own `names` says. Two names in one profile can't share a spelling. Neither can one be the size of an RSA key, or `HIGH`, `MEDIUM` or `DEFAULT`.
- `RSA-3072` takes an RSA key of 3,072 bits or more. A key gets the result of the largest listed size it reaches. One that meets a `require` has to pass that result too. A size has three to five digits and no leading zero.
- One algorithm twice in `allow` and `until` together, or twice in `require`, is a mistake. So is a list such as `HIGH`, `MEDIUM` or `DEFAULT`.

## A base

- With `extends` an axis adds to the base's. What it says of a name in `allow` or `until` wins.
- `require` adds to the base's by itself, so a name put in `allow` is still required.
- `replace: true` drops the base's axis whole. An axis left out keeps the base's. With no base it sets nothing.
- A site's profile can't take a built-in's name.

## Hash and mistakes

- The hash in each record covers the profile's name, version, lists and own names, as `Profile.digest` in hyperi-agent's `scripts/compliance.py` writes them. A site's records have the hash of its checks.
- A mistake in a profile or a site's check file stops the check. The reporter carries on. One summary goes out at high severity as `profile_error` or `checks_error`. The state stays as it was.
- Of several mistakes it names one, in the order `schema/profile.schema.json` gives. A built-in's name comes right after `name`.
