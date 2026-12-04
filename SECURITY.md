# Security policy

## Report a vulnerability

The Lido contributors appreciate your efforts to disclose your findings responsibly and will make every effort to acknowledge your contributions.

To report a vulnerability, [open a private security advisory](https://github.com/lidofinance/tee-signer/security/advisories/new) or write to [teesigner-security@lido.fi](mailto:teesigner-security@lido.fi). There is no bug bounty program for this repository, but valuable, high-quality reports may still be rewarded.

> [!IMPORTANT]
> Please DO NOT file a public issue or pull request on GitHub or disclose the vulnerability publicly in any way before it has been addressed by the Lido contributors.

Please include:

- the module and the commit you looked at,
- what an attacker needs (host access, an operator or approver key, network
  position, nothing),
- what they get: a key or share, a slashable signature, a signature without
  approval, a stopped signer,
- steps or a test that shows it.

## Scope

Issues affecting key custody, slashing safety or approval checks are especially
important in this repository.

## Process

1. Submit your report through one of the channels above.
2. The Lido contributors will evaluate your report and may request additional information or clarification.
3. Once validated, the team will work on a fix and coordinate the release process.
4. After the fix is deployed, a security advisory will be published, and your contribution will be acknowledged (if you wish to be credited).
