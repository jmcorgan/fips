# docs/releases

The release notes of the stable releases, one file per release, from
v0.2.1 on. Each describes its release for the people who run FIPS: what
changed, what to do before and after upgrading, compatibility with older
nodes, and where to get the release. The section layout has varied between
releases; most files open with an "At a glance" section, which from v0.5.1
on is split into "Who should upgrade", "Before you upgrade" and "What
changed".

`CHANGELOG.md` at the repository root is the complete record of changes;
these notes are the version written for operators. `RELEASE-NOTES.md` at the
root carries one release's notes, the same text as its file here. On `maint`
and `master` that is the newest release, or the release being prepared. On
`next` it can trail them, since `next` does not take every release's root
file when a release is merged in.

## How the files are used

`.github/workflows/release.yml` publishes a stable tag's GitHub Release with
the file named `release-notes-<tag>.md` as its body: the tag `v0.5.3` takes
`release-notes-v0.5.3.md`. It reads the file from the tagged commit. When the
file is missing it publishes the Release with an empty body and a warning,
and it never substitutes generated notes. A tag with a pre-release suffix,
such as `v0.5.3-rc1`, gets no file: its Release is marked a pre-release with
a fixed note. The workflow only creates a Release that does not exist yet, so
editing a file after its Release was published does not change the published
body.

The root `README.md` and `docs/README.md` link to this directory.

## Rules for changing it

- The file for a release must be committed before its tag is pushed, at the
  exact name `release-notes-v<version>.md`, or the Release is published empty.
- From v0.5.1 on, links to other repository files are absolute GitHub URLs
  pinned to the release's tag
  (`https://github.com/jmcorgan/fips/blob/v0.5.3/...`), since the notes are
  published as the Release body, outside the tree. The earlier files use
  relative links.
