# Changelog

## 0.1.0 (unreleased)

First release: an egress proxy that masks Korean personal and financial data
and credentials on their way to LLM APIs.

- **Detection:** resident registration, passport, driver's licence, business,
  card, account and phone numbers, e-mails, addresses, names in context, API
  keys, passwords and private keys. Look-alike characters are normalised.
  Field names, column headers and roles (고객, 차주) count as context.
- **Coverage:** URL, headers, JSON, forms, text, base64 content. PDF
  attachments are replaced by their masked text, read in a separate process
  that can neither open files nor sockets (seccomp).
- **Fail-closed:** what cannot be inspected or recorded does not leave. After
  a failed write (a full disk) the proxy recovers by itself; `/_otv/readyz`
  tells whether it can record.
- **Restore mode:** numbered markers, put back in the answer (also streamed)
  for the caller only. The table lives in memory for one request.
- **Audit log:** hash chain, Ed25519 signatures, external anchors,
  entries synced in groups, files split without a stop (the chain goes on
  across them), repeated refusals counted, answers that break off,
  `verify-audit`, and `report` for a period as Markdown.
- **Limits:** requests in flight and body memory (with a short queue), body
  size, header and body time, connections per address, requests per
  application, answers held for restoring, clients that do not
  read their answer, memory for parsed JSON, dot segments in paths.
- **JSON numbers** are forwarded digit by digit.
- **Transport:** TLS and client certificates, reloaded when renewed; plain HTTP only on loopback
  unless `--allow-plaintext` is given.
