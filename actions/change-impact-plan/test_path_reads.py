"""Path-granular read edges (1.6.0; cli's design, spine-approved 2026-10-28 with six required points, (a)-(f)).

A read of `services/<one computed value>/<literal suffix>` touches `services/**/<suffix>/**` and nothing else, so it is
a PATH READ of that glob, not a read of every package beneath services/. Each required point is pinned here EXACT:
  (a) MUST-select on a glob that is NOT a builtin full trigger (`**/migrations/**` plans FULL whatever path_reads does);
  (b) the matcher is component-bounded: depth 1, nested, the directory itself, no cross-component match;
  (c) under-declaration fails by CONTAINMENT, never string equality;
  (d) fail-closed shapes keep today's package-level credit;
  (e) transitive: a file outside every package credits its importer; a package's own path read reaches its dependents
      through the reverse closure;
  (f) the census oracle covers a non-full-trigger glob (selection_census.py, outside this suite).
Run: python3 -m unittest discover -s actions/change-impact-plan -p 'test_*.py' -v
"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import datetime
import edges as E
import plan as P

E.today = lambda: datetime.date(2026, 10, 29)

CFG = {
    "schema": 1,
    "workspace": {"type": "declared", "packages": {
        "identity": {"dir": "services/identity", "deps": []},
        "billing": {"dir": "services/billing", "deps": []},
        "ledger": {"dir": "services/ledger", "deps": []},
        "web": {"dir": "apps/web", "deps": ["identity"]},
    }},
    "edge_scan": {"roots": ["services", "apps"], "reader_dirs": ["scripts"], "reader_job": "root"},
    "jobs": {"root": {"packages": ["identity", "billing", "ledger"]}},
}


class Fixture(unittest.TestCase):
    def setUp(self):
        environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        isolated = patch.dict(os.environ, environment, clear=True)
        isolated.start()
        self.addCleanup(isolated.stop)
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.repo = Path(self._td.name)
        for d in ("services/identity", "services/billing/schema", "services/billing/app", "services/ledger/schema",
                  "apps/web", "scripts"):
            (self.repo / d).mkdir(parents=True, exist_ok=True)
            (self.repo / d / "keep.txt").write_text("k\n")

    def write(self, rel: str, text: str) -> None:
        (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (self.repo / rel).write_text(text)

    def scan(self, cfg=None):
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "add", "-A"], check=True)
        reads: dict = {}
        deps, readers = E.scan(self.repo, cfg or CFG, path_reads=reads)
        return deps, readers, reads

    def reader(self, line: str, ext="py"):
        """identity's deps and path reads when services/identity/x.<ext> holds `line`."""
        self.write(f"services/identity/x.{ext}", line + "\n")
        deps, _, reads = self.scan()
        return sorted(deps["identity"]), sorted(reads["identity"])


class Shapes(Fixture):
    GLOB = "services/**/schema/**"

    def test_each_one_component_form_is_a_path_read_and_no_package_dep(self):
        for line, ext in (('p = ROOT / "services" / svc / "schema"', "py"),
                          ('p = os.path.join(ROOT, "services", svc, "schema")', "py"),
                          ('p = Path(ROOT, "services", args.service, "schema")', "py"),
                          ('p = f"services/{svc}/schema"', "py"),
                          ("const p = `services/${svc}/schema`;", "js"),
                          ('const p = path.join(ROOT, "services", svc, "schema");', "js"),
                          ('p = ROOT / "services" / svc / "schema" / "v1"', "py")):
            with self.subTest(line=line):
                self.setUp()
                deps, reads = self.reader(line, ext)
                self.assertEqual(deps, [])
                self.assertEqual(reads, ["services/**/schema/v1/**" if '"v1"' in line else self.GLOB])

    def test_spine_d_fail_closed_shapes_stay_package_level(self):
        every = ["billing", "ledger"]  # every package beneath services/ but identity itself
        for line in ('p = os.listdir(os.path.join(ROOT, "services", svc))',   # the substituted directory itself
                     'p = f"services/{svc}-x/schema"',                         # a partial component
                     'p = os.path.join(ROOT, "services", *parts, "schema")',   # a splat may hold `/`
                     'p = f"services/{a}/{b}/schema"',                         # two substitutions
                     'p = (ROOT / "services" / svc).rglob("*")',               # a walk of the parent: no suffix
                     'p = ROOT / "services" / name() / "schema"',              # a call
                     'p = ROOT / "services" / parts[0] / "schema"',            # a subscript
                     'p = ROOT / "services" / svc / sub / "schema"',           # two computed components
                     'p = ROOT / "services" / svc / "sch*"'):                  # a glob suffix
            with self.subTest(line=line):
                self.setUp()
                deps, reads = self.reader(line)
                self.assertEqual(reads, [], line)
                self.assertEqual(deps, every, line)

    def test_a_prefix_a_package_owns_keeps_its_owner(self):
        deps, reads = self.reader('p = ROOT / "services" / "billing" / svc / "schema"')
        self.assertEqual((deps, reads), (["billing"], []))

    def test_a_reader_directory_file_still_reads_every_package_beneath_for_its_job(self):
        self.write("scripts/tool.py", 'p = ROOT / "services" / svc / "schema"\n')
        deps, readers, reads = self.scan()
        self.assertEqual(sorted(readers["scripts"]), ["billing", "identity", "ledger"])
        self.assertEqual(all(not v for v in reads.values()), True)


class Matcher(unittest.TestCase):
    def test_spine_b_component_bounded(self):
        m = P.path_read_match
        derived = "services/**/schema/**"  # what the scan derives: the substituted part may span components
        self.assertTrue(m(derived, "services/b/worker/schema/a.json"))  # a nested package, `name = "b/worker"`
        self.assertTrue(m(derived, "services/billing/schema"))
        self.assertFalse(m(derived, "services/billing/app/x.py"))      # precision: a change elsewhere does not match
        self.assertFalse(m(derived, "services/billing/schema2/a.json"))
        g = "services/*/schema/**"
        self.assertTrue(m(g, "services/billing/schema/a.json"))         # depth 1
        self.assertTrue(m(g, "services/billing/schema/v1/a.json"))      # nested
        self.assertTrue(m(g, "services/billing/schema"))                # the directory itself
        self.assertFalse(m(g, "services/billing/sub/schema/a.json"))    # `*` is one component
        self.assertFalse(m(g, "services//schema/a.json"))               # never an empty component
        self.assertFalse(m(g, "services/billing/schema2/a.json"))       # a literal is a whole component
        self.assertFalse(m(g, "services/billing/app/x.py"))

    def test_only_component_bounded_globs_are_valid(self):
        for good in ("services/*/schema/**", "services/**", "a/b"):
            self.assertTrue(P.valid_path_read(good), good)
        for bad in ("*/x", "**", "/a", "a/", "a//b", "a/b*", "a/?", "a/../b", "a/./b", "", None, 3):
            self.assertFalse(P.valid_path_read(bad), bad)

    def test_spine_c_containment_not_equality(self):
        c = P.path_read_covers
        derived = "services/**/schema/**"
        self.assertTrue(c(derived, derived))
        self.assertTrue(c("services/**", derived))
        self.assertFalse(c("services/*/schema/**", derived))        # narrower: misses a nested package's schema
        self.assertFalse(c("services/billing/schema/**", derived))  # narrower: the other services are not covered
        self.assertFalse(c("services/**/schema/v1/**", derived))
        self.assertFalse(c("services/**/schema", derived))          # the directory only, not beneath it
        self.assertFalse(c("apps/**", derived))
        self.assertTrue(c("services/*/schema/**", "services/*/schema/**"))
        self.assertTrue(c("services/**", "services/*/schema/**"))
        self.assertFalse(c("services/*/schema/**", "services/**/schema/**"))


class Graph(Fixture):
    def declared(self, **reads):
        cfg = json.loads(json.dumps(CFG))
        for name, globs in reads.items():
            cfg["workspace"]["packages"][name]["path_reads"] = globs
        return cfg

    def test_spine_a_must_select_on_a_non_full_trigger_glob_and_nothing_else(self):
        cfg = self.declared(identity=["services/**/schema/**"])
        pkgs = P.declared_packages(cfg["workspace"])
        self.assertFalse(P.first_match("services/billing/schema/x.json", P.BUILTIN_FULL_GLOBS))  # not a full trigger
        got = P.classify_paths(["services/billing/schema/x.json"], cfg, pkgs)
        self.assertEqual(sorted(got["affected"]), ["billing", "identity", "web"])  # web depends on identity
        self.assertEqual(got["evidence"]["path_read_owners"],
                         [{"path": "services/billing/schema/x.json", "package": "identity", "glob": "services/**/schema/**"}])
        got = P.classify_paths(["services/billing/app/x.py"], cfg, pkgs)
        self.assertEqual(sorted(got["affected"]), ["billing"])  # a change elsewhere no longer selects the reader

    def test_check_passes_a_declared_or_broader_read_and_fails_a_narrower_one(self):
        self.write("services/identity/x.py", 'p = ROOT / "services" / svc / "schema"\n')
        deps, readers, reads = self.scan()
        for declared, ok in ((["services/**/schema/**"], True), (["services/**"], True),
                             (["services/*/schema/**"], False), (["services/billing/schema/**"], False), ([], False)):
            with self.subTest(declared=declared):
                cfg = self.declared(identity=declared)
                pkgs = P.declared_packages(cfg["workspace"])
                got = E.assess(pkgs, cfg, deps, readers, revision=None, config_path=self.repo / "keep", path_reads=reads)
                undeclared = [f for f in got["failures"] if f.startswith("undeclared path read")]
                self.assertEqual(not undeclared, ok, got["failures"])
                if not ok:
                    self.assertIn("services/**/schema/**", undeclared[0])
                    self.assertIn("workspace.packages.identity.path_reads", undeclared[0])
        cfg = self.declared(identity=["services/**/schema/**", "apps/*/cfg/**"])
        got = E.assess(P.declared_packages(cfg["workspace"]), cfg, deps, readers, revision=None,
                       config_path=self.repo / "keep", path_reads=reads)
        self.assertEqual([x for x in got["stale"] if x.startswith("stale path read")],
                         ["stale path read: identity -> apps/*/cfg/** (no read found; safe, only runs more)"])

    def test_the_assessment_binds_path_reads_and_the_check_validates_them(self):
        self.write("services/identity/x.py", 'p = ROOT / "services" / svc / "schema"\n')
        deps, readers, reads = self.scan()
        cfg = self.declared(identity=["services/**/schema/**"])
        pkgs = P.declared_packages(cfg["workspace"])
        config = self.repo / "ci-plan.json"
        config.write_text(json.dumps(cfg))
        got = E.assess(pkgs, cfg, deps, readers, revision=None, config_path=config, path_reads=reads)
        self.assertEqual(got["path_reads"]["identity"], ["services/**/schema/**"])
        args = dict(revision=None, policy_hash=P.sha256_file(config), pkgs=pkgs, cfg=cfg, scanner_sha=P.sha256_file(Path(E.__file__)))
        self.assertEqual(P.reader_assessment_check(got, **args)["state"], "matched")
        broken = dict(got, path_reads={**got["path_reads"], "identity": ["services/billing*"]})
        broken["assessment_sha256"] = P.canonical_digest({k: v for k, v in broken.items() if k != "assessment_sha256"})
        self.assertEqual(P.reader_assessment_check(broken, **args)["state"], "invalid")

    def test_a_graph_without_path_reads_keeps_its_digest(self):
        pkgs = P.declared_packages(CFG["workspace"])
        before = P.canonical_digest({"schema": 1, "packages": [
            {"name": name, "dir": info["dir"], "deps": sorted(info["deps"])} for name, info in sorted(pkgs.items())]})
        self.assertEqual(P.graph_digest(pkgs), before)
        with_reads = P.declared_packages(self.declared(identity=["services/*/schema/**"])["workspace"])
        self.assertNotEqual(P.graph_digest(with_reads), before)

    def test_a_malformed_declaration_is_refused(self):
        for bad in (["services/*schema/**"], ["services/*/schema/**", "services/*/schema/**"], "services/**", [3]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                P.declared_packages(self.declared(identity=bad)["workspace"])


class Transitive(Fixture):
    def test_spine_e_a_file_outside_every_package_credits_its_importer(self):
        self.write("scripts/cap.py", 'mig = repo / "services" / service / "schema"\n')
        self.write("services/identity/migrate.py", 'RUNNER = "../../scripts/cap.py"\n')
        deps, readers, reads = self.scan()
        self.assertEqual(sorted(reads["identity"]), ["services/**/schema/**"])
        self.assertEqual(sorted(deps["identity"]), [])  # no longer every package beneath services/
        self.assertEqual(sorted(readers["scripts"]), ["billing", "identity", "ledger"])  # the reader job still reads them

    def test_spine_e_a_package_s_own_path_read_reaches_its_dependents(self):
        cfg = json.loads(json.dumps(CFG))
        cfg["workspace"]["packages"]["identity"]["path_reads"] = ["services/*/schema/**"]
        pkgs = P.declared_packages(cfg["workspace"])
        got = P.classify_paths(["services/ledger/schema/a.json"], cfg, pkgs)
        self.assertIn("web", got["affected"])  # web depends on identity, the reader


class Pnpm(Fixture):
    def test_extra_path_reads_declares_a_pnpm_package_s_path_reads(self):
        (self.repo / "pnpm-workspace.yaml").write_text("packages:\n  - 'services/*'\n")
        for name in ("identity", "billing"):
            (self.repo / f"services/{name}/package.json").write_text(json.dumps({"name": name}))
        pkgs = P.discover_pnpm_packages(self.repo, {}, {"identity": ["services/*/schema/**"]})
        self.assertEqual(pkgs["identity"]["path_reads"], {"services/*/schema/**"})
        self.assertEqual(pkgs["billing"]["path_reads"], set())
        with self.assertRaises(ValueError):
            P.discover_pnpm_packages(self.repo, {}, {"ghost": ["services/**"]})


if __name__ == "__main__":
    unittest.main()
