# Governance

LingoPack is maintained by the LingoQL organization. The current model is
maintainer-led, open-source governance:

- **Maintainers** are members of the LingoQL organization with repository
  write access. They review and merge changes, manage releases, and triage
  security reports.
- **Contributors** participate through issues, discussions, and pull requests.
  Anyone can propose changes or raise concerns; consensus is sought on
  user-visible and security-sensitive changes.
- **Decisions** are recorded as Architecture Decision Records under
  `.docs/architecture/decisions/`. Material changes to trust boundaries,
  policy semantics, or wire formats require maintainer approval and an ADR.
- **Security-sensitive changes** require review by at least one maintainer who
  did not author the change, plus updated threat-model/security-test evidence.
- **Releases** follow semantic versioning. Before 1.0, breaking changes are
  documented in the changelog with migration notes. Release artifacts are only
  published from tagged, reviewed commits through CI.
- **Changes to governance** are proposed via a pull request and approved by a
  majority of active maintainers.

The project aims to be transparent about limitations: roadmap items and
non-functional backends are clearly labeled and never presented as complete.
