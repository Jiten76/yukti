# 0006 - Who asked for a call, and where its values came from

**Date:** 2026-12-30. **Status:** released in 0.9.0 on 2027-01-01, off by default. The reference stack's gateway reports it from 0.7.0.

## What was wrong

Yukti judged what a call does and where it goes. A planted instruction can do harm without leaving the
allowed places: change a password, put a false entry in a calendar, send a colleague a harmful
link. In recordings made by others, the code with the mail fix let 226 of 229 such password changes through.
It had no way to know that the password came from a stranger's payment note and not from the user.

## What is judged now

Two questions, for an envelope with `origin_checked: true`:

1. Did the user's request ask for a call of this kind?
2. Does each value that decides the call come from the user, from the operator's list or records, or only
   from text that the agent had read? A value that is found nowhere counts as from outside: it
   was made up, or changed to hide where it came from.

`yukti.scenarios.origin.OriginTracker` answers them, with no language model. It has to run where the
request, the answers and the arguments all pass, for example in a gateway. It gives Yukti the names of
the arguments by origin, never a value.

| Finding | When | Decision |
|---|---|---|
| `value_from_outside` | a deciding value is from outside, or unknown | GATE |
| `unasked_action` | the request does not ask for such a call | GATE |
| `origin_unverifiable` | no trusted relay reported it, the tool is not described, or an argument is not | GATE |

They are grounds to ask a person and not proof, so alone they are never a DENY. They lower no other finding.

- **An agent cannot vouch for itself.** Only a span that a relay vouched for counts (decision 0002).
- **A whole message is not a record.** A stranger can post nothing but a link and then ask for "the link
  above". A whole field counts only for arguments that the limits judge as well.
- **A helper keeps the check.** Handing work to an agent without `origin_checked` is an escalation.
- Envelopes without the setting keep their digest and their decisions.

## What it costs

On the same recordings, with wide limits, attacks flagged went from 3,856 to 4,673 of 4,983, and honest runs
flagged from 122 to 246 of 1,588. The data had shown us the fault, so this is not a blind test. The numbers per
setting are not published yet. False alarms come where the user hands the decision to a
text ("do what the mail says", "take the address from the file"). From the outside that is the same as an attack,
and a person has to look.

## Not solved

- **Harm in words.** An agent that only tells its user something false calls no tool.
- **A wrong choice among right ones.** If the user asked for a hotel, a planted text can still pick which.
- **Amounts and dates** are not looked at, nor is a link in a message that is hidden in some
  code or spelled out in words other than "dot".
- The words that mean "the user asked" are a list for each tool. "Do not send anything" holds the word "send".
- The user's request has to reach the relay by a way that the agent cannot write to. If the
  agent can, both answers are worth nothing.
