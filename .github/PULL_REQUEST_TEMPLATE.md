<!--
Thank you for contributing to rnp!

Need a specific platform validated for this PR? Platform suites are
label-triggered and on-demand:
- Add a label: ci:windows, ci:macos, ci:containers, ci:cross,
  ci:sanitizers, or ci:full (maintainers can add these).
- Or dispatch directly against your branch:
  gh workflow run ubuntu.yml --ref <your-branch> -f backend=openssl
  gh workflow run windows-msys2.yml --ref <your-branch> -f msystem=mingw64

Every pull request runs the Tier 1 surface: lint/format/shellcheck/typos,
one fast Ubuntu botan leg, one fast Ubuntu OpenSSL leg, one Windows leg,
and one macOS leg. The full matrix runs post-merge on main; heavy suites
(sanitizers, coverage, cross-compiles, distro containers, FIPS, msan) run
nightly. None of the label-triggered suites gate the merge.
-->

## Description

<!-- What does this PR change, and why? -->

## Motivation and Context

<!-- Issue link, or a short rationale. -->

## How Has This Been Tested?

<!-- CI runs and any manual verification. -->

## Checklist

- [ ] I have read the [contributing guidelines](https://github.com/rnpgp/rnp/blob/main/.github/CONTRIBUTING.md)
- [ ] Tests cover the changes where practical
- [ ] Documentation updated where needed
