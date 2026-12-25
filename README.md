# llm-footguns

A small scanner for the security mistakes that keep showing up in AI apps: loading
an index that runs code, a chat answer that pulls a remote image and leaks data, an
upload name that writes outside its folder, a dev server open to the network.

It reads your files. It does not import or run them, and it sends nothing anywhere.
Python standard library only, Python 3.10 or newer.

## Use

```bash
pip install .
llm-footguns path/to/project
llm-footguns . --fail-on medium --json
```

The exit code is 1 when something at or above `--fail-on` (default `high`) is found,
so it works as a CI step.

## Rules

| Rule | Severity | Catches |
| --- | --- | --- |
| LF001 | high | `pickle`, `torch.load`, `yaml.load`, `FAISS.load_local` on files that can run code |
| LF002 | high | `debug=True` |
| LF003 | medium | Listening on `0.0.0.0` |
| LF004 | high | An uploaded file name used in a path |
| LF005 | medium | Model or document text passed to `st.markdown` |
| LF006 | high | A shell, `eval` or `exec` with a value built at runtime |
| LF007 | high | A live-looking API key in the project (the key is never printed) |
| LF008 | medium | Raw HTML from a variable |
| LF009 | high | A request or session id joined into a file path |

Silence a line you have checked: `# footguns: ignore LF001`.

## Where the rules came from

Several come from bugs found while auditing my own open source AI projects. Run
against the code before those fixes, it flags the upload path and image leaks in
RAG-Analyzer-Pro, the session file paths in LivePersona, the job file path in
OmniSkill, the pickled index in threat-intel-chatbot and the open host in
osint-intel-dashboard. The other rules cover well known mistakes of the same kind.

## What it will not do

It matches patterns; it does not follow data through your program. It misses bugs,
including missing authentication, SSRF and prompt injection, and it can flag code
that is safe. A clean result is not an audit. JavaScript and TypeScript checks are
line based and narrower than the Python ones.

## Develop

```bash
python -m unittest discover -s tests
```

MIT licensed.
