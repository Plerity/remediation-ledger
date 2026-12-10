# Security

## Reporting a problem

Please report a suspected vulnerability privately, through this repository's
"Report a vulnerability" button (GitHub private vulnerability reporting), and
not in a public issue.

Do not paste real credentials, customer data or production fingerprints that
reveal internal names into an issue, a pull request or a report. To show a
problem, use a small synthetic example, as this project's tests and
`examples/flapping_error.py` do.

## What this library does and does not protect

This library decides whether an automated fix loop may act on a failure and
records what it did in a JSON file on local disk. It makes no network calls,
starts no other program and holds no credentials.

It is a safety rail for a loop you write, not a security boundary. The policy
decides eligibility; the dispatcher you supply decides what a "fix" is and what
it may touch. A fix session started by your dispatcher runs with whatever
access your dispatcher gives it, and text that reaches it from a failure signal
(an error message, a stack trace) is input from outside your trust boundary.
The ledger file is trusted input to the library: anyone who can write to it can
mark a failure resolved, muted or in flight. The ledger and the cycle log are
created with the process's default permissions and hold whatever `kind`,
`surface`, `owner` and `detail` text you pass in, so protect their directory as
you would any file holding that text. The README's "Limits" section says more.

## Supported versions

The latest release.
