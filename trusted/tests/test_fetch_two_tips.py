"""The two target checks fetch the head and base histories only. This runs the rendered step itself against a local
origin and holds that the judges see exactly what they see in a full clone."""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
STEP = "Fetch the head and base histories, then bind base, head and merge-base"
WORKFLOWS = ("trusted-protected-paths", "trusted-workflow-integrity")
SIGNER = ".github/workflows/sign-image.yml"
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t",
       "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def step_script(name):
    text = (ROOT / ".github" / "workflows" / (name + ".yml")).read_text()
    body = text.split("      - name: %s\n" % STEP, 1)[1].split("        run: |\n", 1)[1]
    return textwrap.dedent(re.split(r"\n      - name: |\n      # ", body, maxsplit=1)[0]) + "\n"


def git(cwd, *args, check=True):
    r = subprocess.run(("git",) + args, cwd=cwd, env=ENV, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise AssertionError("git %s: %s" % (" ".join(args), r.stderr))
    return r.stdout.strip()


class TwoTipFetchTests(unittest.TestCase):
    """The history is a criss-cross, so there are two merge bases: a shallow or partial fetch would show here."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = pathlib.Path(cls.tmp.name)
        cls.origin = str(d / "origin")
        git(None, "init", "-q", "-b", "main", cls.origin)
        git(cls.origin, "config", "uploadpack.allowAnySHA1InWant", "true")
        root = cls.commit("root", {SIGNER: "signer\n", "a.txt": "a\n"})
        for branch, path in (("left", "l.txt"), ("right", "r.txt")):
            git(cls.origin, "checkout", "-q", "-b", branch, root)
            cls.commit(branch, {path: branch + "\n"})
        git(cls.origin, "checkout", "-q", "main")
        git(cls.origin, "merge", "-q", "--no-ff", "-m", "m1", "left")
        git(cls.origin, "merge", "-q", "--no-ff", "-m", "m2", "right")
        cls.base = git(cls.origin, "rev-parse", "HEAD")
        git(cls.origin, "checkout", "-q", "-b", "pr", "right")
        git(cls.origin, "merge", "-q", "--no-ff", "-m", "pr merges left", "left")
        git(cls.origin, "rm", "-q", SIGNER)
        cls.head = cls.commit("delete the signer", {"a.txt": "a\nb\n"})
        git(cls.origin, "checkout", "-q", "main")
        cls.live = cls.commit("main moves on", {"later.txt": "later\n"})
        git(cls.origin, "checkout", "-q", "-b", "unrelated", root)
        cls.unrelated = cls.commit("unrelated", {"u.txt": "u\n"})
        git(cls.origin, "tag", "v1")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def commit(cls, message, files):
        for path, body in files.items():
            p = pathlib.Path(cls.origin, path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body)
            git(cls.origin, "add", path)
        git(cls.origin, "commit", "-q", "-m", message)
        return git(cls.origin, "rev-parse", "HEAD")

    def checkout(self):
        """What actions/checkout leaves at fetch-depth 1: the head commit alone, detached."""
        d = tempfile.mkdtemp(dir=self.tmp.name)
        git(d, "init", "-q")
        git(d, "remote", "add", "origin", pathlib.Path(self.origin).as_uri())
        git(d, "fetch", "-q", "--no-tags", "--depth=1", "origin", self.head)
        git(d, "checkout", "-q", "--detach", self.head)
        return d

    def run_step(self, name, d, base, base_ref, path=None):
        out = d + ".out"
        env = {**ENV, "BASE": base, "HEAD_SHA": self.head, "BASE_REF": base_ref, "TOKEN": "not-a-token",
               "GITHUB_OUTPUT": out, "GITHUB_SERVER_URL": "https://github.invalid"}
        if path:
            env["PATH"] = path + os.pathsep + env["PATH"]
        return subprocess.run(["bash", "-c", step_script(name)], cwd=d, env=env, capture_output=True, text=True)

    def judge(self, d, mode, *extra):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "trusted" / "classify.py"), mode, "--manifest",
                            str(ROOT / "trusted" / "manifest.json"), "--repo", "vagarylabs/.github",
                            "--base", self.base, "--head", self.head, *extra],
                           cwd=d, env={k: v for k, v in ENV.items() if not k.startswith("GITHUB_")},
                           capture_output=True, text=True)
        return r.returncode, r.stdout

    def test_both_workflows_carry_the_same_step(self):
        self.assertEqual(step_script(WORKFLOWS[0]), step_script(WORKFLOWS[1]))

    def test_the_judges_see_what_a_full_clone_shows(self):
        full = tempfile.mkdtemp(dir=self.tmp.name)
        git(None, "clone", "-q", pathlib.Path(self.origin).as_uri(), full)
        git(full, "checkout", "-q", "--detach", self.head)
        d = self.checkout()
        r = self.run_step(WORKFLOWS[0], d, self.base, "main")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(git(d, "rev-parse", "--is-shallow-repository"), "false")
        self.assertEqual(git(d, "rev-parse", "refs/remotes/origin/main"), self.live)
        self.assertEqual(len(git(d, "merge-base", "--all", self.base, self.head).split()), 2)
        self.assertEqual(git(d, "merge-base", "--all", self.live, self.head),
                         git(full, "merge-base", "--all", self.live, self.head))
        for args in (("protected-paths", "--event=pull_request", "--base-ref=main"), ("integrity",)):
            with self.subTest(mode=args[0]):
                got, want = self.judge(d, *args), self.judge(full, *args)
                self.assertEqual(got, want)
                self.assertIn(SIGNER, got[1])
        # nothing else came: no other branch's commit, no tag, and the token in no config file
        self.assertNotEqual(subprocess.run(["git", "cat-file", "-e", self.unrelated], cwd=d, env=ENV,
                                           capture_output=True).returncode, 0)
        self.assertEqual(git(d, "tag"), "")
        self.assertNotIn("extraheader", pathlib.Path(d, ".git", "config").read_text())

    def test_a_merge_group_needs_no_base_ref(self):
        d = self.checkout()
        r = self.run_step(WORKFLOWS[1], d, self.base, "")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(git(d, "for-each-ref", "refs/remotes/origin/main"), "")

    def test_a_try_that_unshallowed_and_then_failed_is_tried_again(self):
        # git on PATH runs every command for real; the first fetch then reports failure after doing all its work.
        shim = pathlib.Path(tempfile.mkdtemp(dir=self.tmp.name))
        log = shim / "fetches"
        (shim / "git").write_text(textwrap.dedent("""\
            #!/bin/sh
            [ "$1" = fetch ] || exec '%(git)s' "$@"
            echo "$*" >> '%(log)s'
            '%(git)s' "$@" || exit $?
            [ "$(wc -l < '%(log)s')" -gt 1 ]
            """) % {"git": shutil.which("git"), "log": log})
        (shim / "sleep").write_text("#!/bin/sh\n")
        for tool in ("git", "sleep"):
            (shim / tool).chmod(0o755)
        d = self.checkout()
        r = self.run_step(WORKFLOWS[0], d, self.base, "main", path=str(shim))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("merge-base=", r.stdout)
        fetches = log.read_text().splitlines()
        self.assertEqual(["--unshallow" in f.split() for f in fetches], [True, False], fetches)

    def test_what_cannot_be_fetched_fails_the_step(self):
        for base, base_ref in (("0" * 39 + "1", "main"), (None, "gone"), (None, "main:refs/heads/x")):
            with self.subTest(base=base, base_ref=base_ref):
                r = self.run_step(WORKFLOWS[0], self.checkout(), base or self.base, base_ref)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertNotIn("merge-base=", r.stdout)


if __name__ == "__main__":
    unittest.main()
