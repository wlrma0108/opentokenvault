# Security policy

OpenTokenVault is a security tool, so reports are welcome and taken seriously.

## Reporting

Please report vulnerabilities privately through GitHub's
**Security → Report a vulnerability** on this repository. Do not open a public
issue. Expect an acknowledgement within 7 days.

## Scope

In scope: PII leaking past the proxy (detector bypass, encoding tricks,
uninspected request parts), audit-log forgery that `verify-audit` does not
catch, vault cryptography misuse, crashes or resource exhaustion reachable from
a request.

Known limitations (documented, not vulnerabilities): names are only
detected in a recognisable context, and addresses only in the 시군구 + 도로명/동 +
번호 form; credentials without a known prefix or a label are not detected; response bodies are not inspected; the vault and
its keys are in memory only; a 13–19 digit number that passes Luhn and an
issuer prefix is treated as a card; bank account numbers are only detected next to a banking keyword; a driver's
licence number without separators, a business number without separators, and
passport types other than M and S are only detected next to their label.

## Test data

All identifiers in tests, docs and the benchmark are synthetic. Never commit
real customer data, even masked.
