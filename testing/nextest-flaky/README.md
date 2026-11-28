# testing/nextest-flaky

Fixture tests for `testing/check-nextest-flaky.sh`, the step that reports
tests which passed only on a retry.

The `ci` nextest profile in `.config/nextest.toml` retries a failing test
twice, so a test that fails once and then passes reports green. The checker
reads that profile's JUnit report after the GitHub unit-test jobs run nextest,
and for each test case carrying a `<flakyFailure>` element it emits a GitHub
warning annotation and a line in the step summary. It never fails the step for
a flaky test. It exits 2 when the report is missing or holds no test cases, so
a run with nothing to read is not taken for a clean one.

The checker itself runs only on GitHub, where flaky tests are rare, so a
checker that stopped seeing them would look like a healthy one for months.
These fixtures pin its behaviour instead. Nothing local runs nextest under the
retrying profile, so this fixture run is the only part of the check local CI
makes.

## Files

- `test.sh`: the fixture runner. It runs the checker against each report with
  a fresh `GITHUB_STEP_SUMMARY` and checks the exit status, the warning lines
  and the summary. It also checks a missing report and a report with no test
  cases, both written at run time, which must exit 2. Exit 0 when every case
  behaved, 1 when one did not.
- `clean.xml`: every test passed on its first attempt. No warning and an empty
  summary, and the checker must say it read four cases.
- `flaky.xml`: `tests::flips_once` and `tests::also_flips` each failed once and
  passed on retry. One warning and one summary line each, and nothing for the
  tests that passed first time.
- `failed.xml`: `tests::always_fails` failed all three attempts (`<failure>`
  and two `<rerunFailure>` elements). Not a flake: the nextest step's own red
  covers it, so the checker reports nothing.

The three reports are real JUnit output from cargo-nextest 0.9.146 under this
repository's `ci` profile, run over a throwaway four-test crate named
`flakydemo`. They are recorded, not generated, and the crate is not in the
tree.

## How it is run

`test.sh` runs in the ci-parity job of `.github/workflows/ci.yml` (step "Check
the flaky-test reporter against its fixtures") and as the `nextest-flaky`
stage of `testing/ci-local.sh` (`run_nextest_flaky`). The two are kept in step
by hand, and `testing/check-ci-parity.sh` maps the GitHub step to the local
result.

## Rules for changing it

- The checker parses the report with awk, relying on quick-junit writing one
  element per line. A fixture edited by hand must keep that layout, or it
  tests a format nextest does not emit. A new fixture is best recorded from a
  real nextest run.
- A change to what the checker prints (the `::warning title=Flaky test::`
  prefix, the summary line, the count line) has to be matched in `test.sh`,
  whose greps would otherwise fail.
