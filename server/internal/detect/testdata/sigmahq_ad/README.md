# SigmaHQ Active Directory rules (test copies)

These files are unmodified copies of public rules from
[SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), taken at commit
`ddf1d4f87fd283513ac1dbf7e178c8a4064047df`. They exist only as test input for
`../../sigmahq_ad_test.go`, which checks that HomeXDR's Sigma engine loads them and that
the ones it can run fire on events shaped like the Windows agent's domain controller events.
HomeXDR does not bundle or ship them; users import SigmaHQ in the console (see
`docs/active-directory.md`).

Layout follows upstream:

- the top folder holds rules from `rules/windows/builtin/security/` (and its
  `account_management/` subfolder) plus `rules/windows/builtin/ldap/win_ldap_recon.yml`
- `rules-placeholder/` holds three rules from SigmaHQ's `rules-placeholder/windows/builtin/security/`
  that use `|expand` placeholders, kept to test the "unsupported feature" path

## License

SigmaHQ detection rules are published under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Each
file keeps its original `author` field and rule `id`, which is the attribution the license
requires; do not strip or rewrite them. Refresh the copies from a newer SigmaHQ commit by
replacing the files and updating the commit above, then adjust `sgCases` in the test if a
rule moved between classes.
