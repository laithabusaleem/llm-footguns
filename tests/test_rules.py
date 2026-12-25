import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from llm_footguns.cli import main
from llm_footguns.rules import check

BAD_PY = {
    "LF001": "import pickle\npickle.load(f)",
    "LF002": "app.run(debug=True)",
    "LF003": "uvicorn.run(app, host='0.0.0.0')",
    "LF004": "os.path.join(tmp, uploaded_file.name)",
    "LF005": "st.markdown(answer)",
    "LF006": "subprocess.run(cmd, shell=True)",
}
GOOD_PY = [
    "json.load(f)",
    "torch.load(p, weights_only=True)",
    "yaml.load(f, Loader=yaml.SafeLoader)",
    "app.run(host='127.0.0.1', debug=False)",
    "os.path.join(tmp, safe_name)",
    "st.markdown('# Title')",
    "subprocess.run(['git', 'status'])",
]
BAD_JS = {
    "LF003": "server.listen(3000, '0.0.0.0')",
    "LF006": "execSync(`git clone ${url}`)",
    "LF008": "<div dangerouslySetInnerHTML={{ __html: reply }} />",
    "LF009": "await readFile(join(dir, req.params.id))",
}


class Rules(unittest.TestCase):
    def rules(self, path, code):
        return {f.rule for f in check(path, code)}

    def test_python_bad(self):
        for rule, code in BAD_PY.items():
            self.assertIn(rule, self.rules("a.py", code), code)

    def test_python_good(self):
        for code in GOOD_PY:
            self.assertEqual(set(), self.rules("a.py", code), code)

    def test_javascript(self):
        for rule, code in BAD_JS.items():
            self.assertIn(rule, self.rules("a.ts", code), code)
        self.assertEqual(set(), self.rules("a.ts", "// eval(x)\nserver.listen(3000, '127.0.0.1')"))

    def test_checked_values_are_left_alone(self):
        self.assertEqual(set(), self.rules("a.py", "st.markdown(safe_markdown(answer))"))
        self.assertEqual(set(), self.rules("a.ts", "if (!ID.test(id)) throw err\nreturn join(dir, `${id}.json`)"))
        self.assertIn("LF001", self.rules("a.py", "FAISS.load_local(path, embeddings)"))

    def test_secret_is_found_and_never_echoed(self):
        fake = "sk-proj-" + "a1B2" * 10
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".env").write_text(f"KEY={fake}\n")
            out = StringIO()
            with redirect_stdout(out):
                code = main([tmp, "--json"])
        self.assertEqual(1, code)
        self.assertEqual("LF007", json.loads(out.getvalue())[0]["rule"])
        self.assertNotIn(fake, out.getvalue())

    def test_ignore_comment_and_broken_file(self):
        self.assertEqual(set(), self.rules("a.py", "pickle.load(f)  # footguns: ignore LF001"))
        self.assertEqual(set(), self.rules("a.py", "def ("))


if __name__ == "__main__":
    unittest.main()
