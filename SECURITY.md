# Security Policy

## Supported Versions

| Version                                                | Supported          |
|--------------------------------------------------------|--------------------|
| `main`                                                 | :white_check_mark: |
| latest release, until `main` works towards a new major | :white_check_mark: |
| older releases                                         | :x:                |

Security fixes land on `main` and ship with the next release. Once `main` works
towards a new major release (before 1.0: a new `0.y`), we do not make patch
releases for the already released major version, as that would mean maintaining
multiple branches.

Need fixes backported to a released version? That is available under a partner
contract, see [ramaproxy.com](https://ramaproxy.com).

## Reporting a Vulnerability

Please report vulnerabilities privately in English. You can either email
security [at] plabayo [dot] tech or
[submit a private vulnerability report on GitHub](https://github.com/plabayo/rama/security/advisories/new).

To encrypt an email report, use the [Rama Security OpenPGP public key](https://ramaproxy.org/.well-known/rama-security.asc).
Verify its fingerprint before sending sensitive details.

```text
95AB 97C3 EC3B 1A50 54E8  8840 6CE2 2FB4 F556 CB1D
```

When investigating and reporting a vulnerability, please follow these guidelines.

- Do not take advantage of the vulnerability or problem you have discovered, for example by downloading more data than necessary to demonstrate the vulnerability or deleting or modifying other people's data.
- Do not reveal the problem to others until it has been resolved.
- Do not use attacks on physical security, social engineering, distributed denial of service, spam or applications of third parties.
- Do provide sufficient information to reproduce the problem, so we will be able to resolve it as quickly as possible. Complex vulnerabilities may require further explanation!

