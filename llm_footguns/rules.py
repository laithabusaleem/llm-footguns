"""The rules: pattern checks for common mistakes in AI apps."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

RULES = {
    "LF001": ("high", "Loading this file can run code: use JSON, safetensors or a safe loader"),
    "LF002": ("high", "Debug mode exposes tracebacks and, on some servers, a code console"),
    "LF003": ("medium", "Listening on every interface: require authentication or bind to 127.0.0.1"),
    "LF004": ("high", "A user-supplied file name reaches a path: take the base name and check the folder"),
    "LF005": ("medium", "Model or document text rendered as Markdown can load remote images and leak data"),
    "LF006": ("high", "A shell or interpreter runs a value built at runtime"),
    "LF007": ("high", "This looks like a live secret committed to the project"),
    "LF008": ("medium", "Raw HTML is injected from a variable"),
    "LF009": ("high", "A request parameter reaches a file path: check it stays inside the folder"),
}


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int

    @property
    def severity(self) -> str:
        return RULES[self.rule][0]

    @property
    def message(self) -> str:
        return RULES[self.rule][1]


SECRET = re.compile(
    r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,}|gh[pousr]_[A-Za-z0-9]{36,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35})"
)

CLEANER = re.compile(r"safe|saniti[sz]|strip|escape|clean", re.I)
# A check just above a path join (regex test, basename, validator) means it was thought about.
GUARD = re.compile(r"\.test\(|\bbasename\(|\b(?:assert|validate|require|is)[A-Z]\w*(?:Id|Path|Name|Safe)\w*\(")

JS_RULES = [
    ("LF003", re.compile(r"""(?:\.listen\(|host(?:name)?\s*[:=])[^;\n]*["']0\.0\.0\.0["']""")),
    ("LF006", re.compile(r"(?<![\w.])(?:exec|execSync)\(\s*(?:`[^`]*\$\{|[A-Za-z_]\w*\s*\+)|(?<![\w.])eval\(\s*[A-Za-z_]")),
    ("LF008", re.compile(r"dangerouslySetInnerHTML=\{\{\s*__html:\s*(?![\"'`])|\.innerHTML\s*=\s*(?![\"'`\s])")),
    ("LF009", re.compile(r"\b(?:join|resolve)\([^;\n]*\b(?:req|request|ctx)\.(?:params|query|body)\b")),
    ("LF009", re.compile(r"\b(?:join|resolve)\([^;\n]*`[^`]*\$\{\s*(?:id|sessionId|jobId|traceId|fileName|filename)\b")),
]


def _name(node: ast.AST) -> str:
    """Dotted name of a call target, e.g. 'pickle.load'."""
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    return node.id if isinstance(node, ast.Name) else ""


def _kw(call: ast.Call, key: str):
    return next((k.value for k in call.keywords if k.arg == key), None)


def _is(node, value) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _literal(node) -> bool:
    return isinstance(node, ast.Constant)


class _Python(ast.NodeVisitor):
    def __init__(self) -> None:
        self.hits: list[tuple[str, int]] = []

    def hit(self, rule: str, node: ast.AST) -> None:
        self.hits.append((rule, node.lineno))

    def visit_Call(self, node: ast.Call) -> None:
        name = _name(node.func)
        tail = name.rsplit(".", 1)[-1]
        first = node.args[0] if node.args else None

        if name in {"pickle.load", "pickle.loads", "joblib.load", "dill.load", "dill.loads"}:
            self.hit("LF001", node)
        elif name == "torch.load" and not _is(_kw(node, "weights_only"), True):
            self.hit("LF001", node)
        elif name == "yaml.load":
            loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in _name(loader):
                self.hit("LF001", node)
        if _is(_kw(node, "allow_dangerous_deserialization"), True) or name.endswith("FAISS.load_local"):
            self.hit("LF001", node)

        if tail in {"run", "run_server", "launch"} and _is(_kw(node, "debug"), True):
            self.hit("LF002", node)
        host = _kw(node, "host") or _kw(node, "server_name")
        if isinstance(host, ast.Constant) and host.value == "0.0.0.0":
            self.hit("LF003", node)

        if name in {"os.path.join", "Path", "pathlib.Path"} and any(
            isinstance(a, ast.Attribute)
            and a.attr in {"name", "filename"}
            and re.search(r"upload|file|attachment", _name(a.value), re.I)
            for a in node.args
        ):
            self.hit("LF004", node)

        cleaned = isinstance(first, ast.Call) and CLEANER.search(_name(first.func))
        if name == "st.markdown" and first is not None and not _literal(first) and not cleaned:
            if not _is(_kw(node, "unsafe_allow_html"), True):
                self.hit("LF005", node)
            else:
                self.hit("LF008", node)

        if name in {"os.system", "os.popen", "eval", "exec"} and first is not None and not _literal(first):
            self.hit("LF006", node)
        elif name.startswith("subprocess.") and _is(_kw(node, "shell"), True) and not _literal(first):
            self.hit("LF006", node)

        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        right = node.right
        if (
            isinstance(node.op, ast.Div)
            and isinstance(right, ast.Attribute)
            and right.attr in {"name", "filename"}
            and re.search(r"upload|attachment", _name(right.value), re.I)
        ):
            self.hit("LF004", node)
        self.generic_visit(node)


def check(path: str, text: str) -> list[Finding]:
    """All findings for one file. `# footguns: ignore LF001` on a line silences it."""
    lines = text.splitlines()
    hits: list[tuple[str, int]] = []
    if path.endswith(".py"):
        visitor = _Python()
        try:
            visitor.visit(ast.parse(text))
        except (SyntaxError, ValueError, RecursionError):
            pass
        hits += visitor.hits
    elif path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        for number, line in enumerate(lines, 1):
            if line.lstrip().startswith(("//", "*")) or len(line) > 1000:
                continue
            guarded = any(GUARD.search(earlier) for earlier in lines[max(0, number - 7) : number])
            hits += [
                (rule, number)
                for rule, pattern in JS_RULES
                if pattern.search(line) and not (rule == "LF009" and guarded)
            ]
    hits += [("LF007", n) for n, line in enumerate(lines, 1) if SECRET.search(line[:2000])]

    out = []
    for rule, number in sorted(set(hits), key=lambda h: (h[1], h[0])):
        line = lines[number - 1] if 0 < number <= len(lines) else ""
        if not re.search(rf"footguns:\s*ignore\b[^\n]*{rule}", line):
            out.append(Finding(rule, path, number))
    return out
