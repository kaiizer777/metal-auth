# Changesets

Every user-visible change ships with a short Markdown entry in this
directory. Pick the bucket that matches the change:

- `major/` — breaking changes (`### Breaking Changes`)
- `minor/` — new features (`### Added`)
- `patch/` — fixes (`### Fixed`)

Drop one `.md` file per change, named after the branch or issue
(e.g. `minor/oauth-pkce.md`). The file body is description only:
one or two sentences on what changed for users, not how it was
implemented. No headings or label titles inside the entry (no
`Breaking Changes`, `Added`, `Fixed`, `Major`, or semver-level
titles) — the directory already encodes the level. No YAML
frontmatter (`---`) at the start of the entry.

At release time the entries are compiled into a dated section of
`CHANGELOG.md` and the processed files are deleted:

```bash
rustc --edition 2024 scripts/release.rs -o /tmp/release
/tmp/release v0.5.0
```

Do not edit `CHANGELOG.md` by hand for unreleased work. Hand-written
content under `## [Unreleased]` stays there; a release inserts its
dated section after the `[Unreleased]` block.
