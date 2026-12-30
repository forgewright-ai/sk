# spark: build and test

spark is a local AI at the shell prompt, for Linux, macOS and Windows
through WSL 2. It is Python and shell with no build step: the checkout
runs as it is.

```sh
git config core.hooksPath .githooks   # once: turns the hooks on
python3 bin/spark help                # run this checkout
sh tests/gate.sh fast                 # what a commit runs, in seconds
sh tests/gate.sh full                 # what GitHub runs, about 7 minutes
python3 tests/docs_test.py            # one suite alone
```

- The hooks and GitHub call `tests/gate.sh`, the one list of tests. A
  full run has four groups: `sh tests/gate.sh full lint`, `smoke`,
  `serve` or `rest` runs one.
- GitHub runs the full gate once for each commit, on Ubuntu and macOS,
  and the installer in five Linux containers.
- A test of `bootstrap.sh` or `install.sh` uses a scratch `HOME` and
  `XDG_*` directories.
- shellcheck, zsh, bubblewrap and mandoc are what the full gate needs
  beside python3 and git. A missing shellcheck is skipped with a notice.
- The code is in `bin/spark` and `lib/spark/`, the shell widgets in
  `home/.config/spark/`, the tests in `tests/`.

`docs/REFERENCE.md` is the full reference and does not load by itself.
Read the section you need: "Layout", "Contracts", "The grammar",
"Adding things", "Verifying a claim", "The gate", "The audition",
"Releasing", "Patches" or "Never".
