# docs/logos

The project's artwork, as PNG.

- `fips_banner.png`: the 1584 by 672 banner shown at the top of the root
  `README.md`, which links it by the relative path `docs/logos/fips_banner.png`.
- `fips_logo.png`: the 1024 by 1024 square logo. Nothing in the tree links or
  packages it.

Neither file is built from a source in the tree, and neither ships in a
package or in the published crate (the crate's `include` list leaves out
`docs/`). Renaming or moving the banner means changing the link at the top of
the root `README.md`.
