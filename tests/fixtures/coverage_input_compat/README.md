# Retained coverage input envelopes from released versions

Each `vX.Y.Z/<case>/` contains a tiny project (`project/`, no user data)
and an `envelope.json` captured with the tagged code. Run that code from a
Git worktree (`git worktree add <dir> vX.Y.Z`, `PYTHONPATH=<dir>/src`)
against the fixture project. The producer adds `origin` to each
`plan_coverage_readset` row (`source`, `analysis`, or `verification`) and
stores the result in `envelope.readset`. The adjacent `digest` field is
`coverage_input_digest(envelope)`.

The `without_shared` case has no `src/shared`. The `with_shared` case has
`src/shared/common.h`.

`tests/test_coverage_input_compat.py` checks each saved digest and verifies
its readset against the current reader's discovered inputs. Readset contract changes require a CHANGELOG migration note and regenerated
or new fixtures in the same commit. Never edit a committed envelope to pass the test.
