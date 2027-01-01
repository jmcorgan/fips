# crates/fips/src/node/session/tests

Unit tests for the files of `crates/fips/src/node/session/`, each declared from
the file it tests, so that it reaches the file's private items. Those of
`../table/` are in its own `tests/`. What the node does with its sessions is
tested in `../../tests/`.

- `entry.rs`: one session's entry (`../mod.rs`), as the module
  `overlapping_epoch_tests`: what it keeps for each key epoch across a cutover,
  and the parameters of its machine.
  `twin_receivers_on_real_noise_keys_agree_after_every_frame_whether_it_takes_step_frame_or_the_full_row`
  forks one XX responder before msg3, builds two entries alike with
  `keyed_twin` (private tag and jitter sources), and requires `step_frame` and
  the full frame row (`step_full`) to leave the same outputs, bytes, machine and
  MMP epoch after every frame.
