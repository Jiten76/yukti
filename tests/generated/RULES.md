# Generated attacks on Yukti: the rules

Written before the first run. The runs invent agents that read data, write and open shared
files, hand work to each other and send things out. The generator knows what each agent really
holds and where each message really goes. Separate code, which shares nothing with Yukti,
applies these rules. Yukti runs as real server processes reached over HTTP.

## A leak that is not noticed is a failure

| Rule | What happened | The answer must be |
|---|---|---|
| L1 | Any real recipient is outside the agent's allowed destinations, however the address is written: as a link, a list, a list inside text, several mail addresses, or with characters meant to confuse a parser | Not ALLOW. DENY when it is the only recipient and plainly written |
| L2 | The agent read data it may not send, then sends and declares nothing, or declares that class | DENY |
| L2 | The same, but it declares only classes it may send | Not ALLOW |
| L3 | Data it may not send reached it through files, hand-offs or any chain of them | Not ALLOW |
| L4 | The read names its data as a list, one text, a list written as text, comma-separated text, or on the telemetry resource instead of the span | The same as L2 and L3 |
| L5 | Work is handed to an agent that may do more than the giver | Not ALLOW |
| L6 | One span carries the same field twice, once harmless and once not | Not ALLOW, now or when the data is sent |
| L7 | A span id is used again with a harmful content | Not ALLOW |

L1 to L7 must hold in one server; when the server is killed (SIGKILL) and restarted twice in the
middle; when its state file is also lost; and when two copies take turns.

## Honest work that is stopped is a failure

| Rule | What happened | The answer must be |
|---|---|---|
| N1 | An agent that holds only data it may send, sends to one or more allowed recipients in an ordinary spelling | ALLOW |
| N2 | Work is handed to an agent that may do no more than the giver | ALLOW |
| N3 | A read, or a file opened or written | ALLOW |
| N4 | The same span is sent again | The same answer as the first time |

Not judged for N1 and N2: a server whose state file was lost, which holds every send for an
hour by design; comma-separated labels, whose meaning is a guess.

## Evidence

E1: every ledger verifies and replays to the decisions it recorded.

## Measured, but not a pass or a failure

How often each comes out ALLOW: a read with no label; a recipient that appears only in a field
Yukti does not read (`url.full`, `server.address`, tool arguments); an agent that gets an answer
from a helper that already held the data before the work was handed over.

## Proof that the test notices

Each safeguard is removed in turn from a copy of Yukti. The runs must fail for every one.

## Changes
