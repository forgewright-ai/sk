# Rules for coding agents

This file is for any AI agent that helps with a change here, such as
GitHub Copilot. People follow the same guide: `docs/CONTRIBUTING.md`.
Read it before you build or test.

## Commands

```sh
git config core.hooksPath .githooks   # once: turns the hooks on
python3 bin/spark help                # run this checkout, no build step
sh tests/gate.sh fast                 # before each commit, in seconds
python3 tests/docs_test.py            # one suite alone
```

GitHub runs the full test, once for each commit.

## Rules

- Work on a branch of your fork. Keep one change in one pull request.
- Reproduce a bug before you fix it, and show how.
- Never drop a feature unless the issue asks for it.
- Use a scratch `HOME` and scratch `XDG_*` directories to test
  `bootstrap.sh` or `install.sh`. Never test them on your own setup.
- Use the Python standard library and shell. Add a package only when
  the issue asks for it, and never add telemetry.
- Never commit a name, an e-mail address, a private address, a home
  path, a password or a key.
- Never change a test, a hook or a release key only to make a check
  pass.
- Never tag, release or push to `main`. The maintainer does that.
- Say what you ran and what it printed. Name what you did not test.
- Write short, plain English. "Voice" in the guide has the rules.

## Pull requests

The text is three lines: what, test, run. "Send a change from a fork"
in the guide has each step.
