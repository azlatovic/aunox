# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use **Security → Report a vulnerability** on this
repository's GitHub page; the report is visible only to the maintainer.

Say which version you run, what an attacker needs (network access, a login) and how to
reproduce it. Do not include real addresses, user names, logs or passwords from your network.

This is a one-person project: you will get an answer, but there is no guaranteed response time.

## Supported versions

Only the latest release gets fixes.

## Known limits

- The UI is plain HTTP; use it inside a management network or behind an HTTPS reverse proxy.
- Wrong passwords are slowed down, but there is no lockout.
- GELF over UDP is not authenticated: limit the senders in Settings and with a firewall.
