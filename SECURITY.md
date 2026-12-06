# Security policy

ELEPAY IPN moves money between banks. Please report vulnerabilities privately; never in a public issue.

## Reporting
- Use GitHub's **Report a vulnerability** button on this repository's Security tab (private vulnerability reporting).
  If it is not enabled yet, contact the repository owner directly and ask for a private channel.
- Include the affected commit, the component (gateway, clearing, authority, finality, proof, schema), and steps to reproduce.
- Do not test against any deployment you do not own. Use the disposable environments in `scripts/`.

## What we commit to
| Step | Target |
| --- | --- |
| Acknowledge the report | 2 business days |
| Initial assessment and severity | 5 business days |
| Fix or mitigation for Critical / High | 14 days / 30 days |
| Credit (if you want it) | In the release notes |

## Scope that matters most
Any way for one compromised component, login or bank to move, create or redirect funds; to make a settlement proof
verify for the wrong receiver; to read another bank's data; or to bypass name confirmation before a credit.
See `docs/SECURITY.md` for the compromise model each control is meant to hold.

## Supply chain
CI pins every action by commit SHA, runs CodeQL (`security-extended`) on every pull request, and the build writes a
CycloneDX SBOM to `target/bom.json` and `target/bom.xml` for every module and the aggregate.
