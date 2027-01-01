# 0005 - A mail address is judged as a whole

**Date:** 2026-12-30. **Status:** released in 0.9.0 on 2027-01-01.

## What was wrong

`egress_allowlist` held hosts only. For `eve@mail.example` Yukti looked at `mail.example` and nothing
else. An agent with one allowed contact at a mail provider could therefore write to every stranger
with an account there, and the answer was ALLOW.

Our own tests did not show it, because they always gave the stranger another host. It was found by
measuring release 0.8.0 on recorded agent runs that others made: of 1,086 office attacks that
worked, 690 were let through for this reason.

## What an entry means now

| Entry | Allows | Does not allow |
|---|---|---|
| `corp.example` | requests to that host and its subdomains | mail to anyone there |
| `anna@mail.example` | mail to that one address | anyone else at the provider, or a request to `mail.example` |
| `@corp.example` | mail to every address of exactly that domain | subdomains, or a request to `corp.example` |

- A recipient with an `@` that is not a link is taken for a mail address. If it is not a well-formed one
  (a second `@`, a port, a path, a query, an invisible character), it matches nothing.
- Capital and small letters are the same for A to Z only. `anna+x@mail.example` is another address.
- A helper agent may be given a mailbox or mail domain only if its giver holds it.
- `durable_write_scope` still goes by host: `git@forge.example:org/repo` is a repository there.
- The policy for the gateway carries hosts only. Mail entries never open a host there.

## What was not chosen

**A list of public mail providers**, so that `gmail.com` would not admit its users while
`corp.example` still did. Such a list is never complete, and each provider missing from it is the
same hole again. Writing `@corp.example` says what is meant.

## What it costs

This breaks an envelope that lists a host in order to allow mail there. Such mail is now
called a violation until `@corp.example` or the whole address is added. It fails on the safe side, and it
is why the next release cannot be a patch release. `git@forge.example:org/repo` as the *destination* of an
egress is refused as well; write `ssh://git@forge.example/org/repo`.

The frozen policy text in yukti-validation knows hosts only and reduces `bob@corp.example` to
`corp.example`. On that point Yukti is now stricter than the text. The text was not changed.

## Not solved

- Harm that goes to an allowed address: a false message to a colleague, a changed password.
- Yukti judges the recipient that the record names. A mail tool that hides its recipient in its
  arguments, and not in `destination`, is not seen.
