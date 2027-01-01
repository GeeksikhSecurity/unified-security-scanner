# Contributing

```bash
tools/install.sh .tools          # Linux x86-64
export PATH="$PWD/.tools:$PATH"
python3 -m uss selftest
python3 -m unittest discover -s tests
```

- One change per pull request, with a test that fails before the fix.
- Use only the Python standard library at run time.
- An unknown exit code or output from a tool is an error, never an empty result.
- Assemble sample secrets at run time. Never commit one, and never print a match.
- To add an engine, implement `name`, `version`, `applies`, `selftest` and `scan`, then add it to
  `uss/engines/__init__.py` and the README table.

Report security problems privately, as described in [SECURITY.md](SECURITY.md).
