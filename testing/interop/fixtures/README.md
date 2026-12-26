# Recorded runs for the interop self-tests

Real recordings, judged by the self-tests of the mixed-version scenarios in
the directory above, so that a rule is shown on what the daemons do and not
on an invented record.

| File | What it is |
| --- | --- |
| `compat-<scenario>-red.jsonl` | A run of the scenario on a build with the defect it exists for. It must fail. |
| `compat-<scenario>-green.jsonl` | A sound run. It must pass. |
| `mesh-<node>.log` | The rekey cutover lines of each node of one sound `compat-mesh` run: a1 and a2 were commit `ce4a1ed4`, b1 v0.5.4, c1 v0.6.0. |

The first two are read by `judge.py --self-test`, which also judges each with
one input at a time missing or wrong. The logs are read by
`checks.sh --rekey-controls`, which takes lines and whole logs away. The
record format is described in `pair.py`.

| Recordings | Dialler | Answerer |
| --- | --- | --- |
| `compat-second-transport-red` | v0.5.4 | `67c4c60e6` |
| every other red one | `6b9768fa` | `6b9768fa` |
| `compat-second-transport-green` | v0.5.4 | `ce4a1ed4` |
| every other green one | `ce4a1ed4` | `ce4a1ed4` |

Two things in them are on purpose. The sound redials have one answer where
the red ones have three, and the sound restart has no answer dropped on its
one-way address: a rule that asked for more would fail sound runs.

## Making them again

When `pair.py` records something else, or a scenario's timing changes, record
both runs again and trim them to what the judge reads. The red one comes from
a run against the build with the defect (`compat.sh --cell`, see the README
above):

```bash
python3 testing/interop/judge.py --trim \
    <run-base>/compat/pairs/<id>/record.jsonl \
    > testing/interop/fixtures/compat-<scenario>-red.jsonl
```

For the logs, keep each node's `Rekey cutover complete` and
`FSP rekey cutover complete` lines from `<run-base>/compat/compat-mesh/`.
Never edit a recording by hand: the self-tests make their own changes.
