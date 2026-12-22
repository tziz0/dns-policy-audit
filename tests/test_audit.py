import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dns_policy_audit import (  # noqa: E402
    ALLOW, BLOCK, REDIRECT, Policy, ProfileError, load_policy, main, obsolete_allows, redundant_rules)

EXAMPLES = ROOT / "examples"


def rule(host, do, group=0, status=1):
    return {"PK": host, "group": group, "action": {"do": do, "status": status}}


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def load(self, rules, groups=(), **profile):
        path = Path(self.tmp.name, "profile.json")
        path.write_text(json.dumps({"profile": {"rule": rules, "grp": list(groups), **profile}}))
        return load_policy(path)

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main([str(a) for a in args])
        return code, out.getvalue()


class Precedence(unittest.TestCase):
    policy = Policy(
        exact={"example.com": BLOCK, "ok.example.com": ALLOW, "zip": BLOCK},
        globs=[("*.ads.example.org", BLOCK), ("good.*", ALLOW)],
        blocklist=frozenset({"listed.net"}),
    )

    def check(self, host, action, source):
        verdict = self.policy.verdict(host)
        self.assertEqual((verdict.action, verdict.source), (action, source))

    def test_exact_beats_parent(self):
        self.check("ok.example.com", ALLOW, "ok.example.com")

    def test_closest_parent_wins(self):
        self.check("a.ok.example.com", ALLOW, "ok.example.com")
        self.check("a.example.com", BLOCK, "example.com")

    def test_wildcard_beats_tld(self):
        self.check("good.zip", ALLOW, "good.*")
        self.check("other.zip", BLOCK, "zip")

    def test_similar_name_is_not_a_subdomain(self):
        self.check("notexample.com", ALLOW, "default")

    def test_blocklist_covers_subdomains(self):
        self.check("a.listed.net", BLOCK, "block list: listed.net")

    def test_case_and_trailing_dot(self):
        self.check("OK.Example.com.", ALLOW, "ok.example.com")


class Loading(Case):
    def test_reports_every_problem(self):
        _, problems = self.load([
            rule("a.example.com", BLOCK), rule("a.example.com", ALLOW), rule("b.example.com", 9),
            rule("c.example.com", BLOCK, group=7), rule("bad host", BLOCK), "text"])
        self.assertEqual(len(problems), 5, problems)

    def test_paused_rules_and_folders_are_ignored(self):
        policy, _ = self.load(
            [rule("a.example.com", BLOCK, status=0), rule("b.example.com", BLOCK, group=1)],
            [{"PK": 1, "action": {"status": 0}}])
        self.assertEqual(policy.exact, {})

    def test_folder_action_overrides_rule(self):
        policy, _ = self.load([rule("a.example.com", ALLOW, group=1)], [{"PK": 1, "action": {"do": BLOCK, "status": 1}}])
        self.assertEqual(policy.exact, {"a.example.com": BLOCK})

    def test_country_rules_are_counted_not_rejected(self):
        policy, problems = self.load([rule("@CA", BLOCK), rule("AS64500", BLOCK)])
        self.assertEqual((policy.geo_rules, policy.exact, problems), (2, {}, []))

    def test_default_action(self):
        policy, _ = self.load([], da={"do": REDIRECT})
        self.assertEqual(policy.verdict("example.com").action, REDIRECT)

    def test_wrong_file_is_an_error(self):
        path = Path(self.tmp.name, "x.json")
        for text in ("{}", "[]", "not json"):
            path.write_text(text)
            with self.assertRaises(ProfileError):
                load_policy(path)


class Pruning(unittest.TestCase):
    def test_redundant_needs_the_closest_parent_to_agree(self):
        policy = Policy(exact={"example.com": BLOCK, "a.example.com": BLOCK,
                               "ok.example.com": ALLOW, "x.ok.example.com": BLOCK})
        self.assertEqual(redundant_rules(policy), [("a.example.com", "example.com")])

    def test_allow_is_kept_while_something_would_block(self):
        policy = Policy(
            exact={"example.com": BLOCK, "a.example.com": ALLOW,  # parent rule
                   "b.example.net": ALLOW,                        # listed itself
                   "c.example.net": ALLOW,                        # a subdomain is listed
                   "d.example.net": ALLOW,                        # a wildcard hits a subdomain
                   "e.example.zip": ALLOW, "zip": BLOCK,          # top-level domain rule
                   "unused.example.org": ALLOW},
            globs=[("*.d.example.net", BLOCK)],
            blocklist=frozenset({"b.example.net", "x.c.example.net"}))
        self.assertEqual(obsolete_allows(policy), ["unused.example.org"])

    def test_allow_is_kept_when_the_default_is_not_allow(self):
        self.assertEqual(obsolete_allows(Policy(exact={"example.com": ALLOW}, default=REDIRECT)), [])

    def test_removing_an_obsolete_allow_changes_nothing(self):
        blocklist = frozenset({"assets.cdn.example.com"})
        policy, _ = load_policy(EXAMPLES / "before.json", blocklist)
        for host in obsolete_allows(policy):
            smaller = Policy({k: v for k, v in policy.exact.items() if k != host}, policy.globs, policy.default, blocklist)
            for name in (host, f"sub.{host}"):
                self.assertEqual(policy.verdict(name).action, smaller.verdict(name).action)


class Commands(Case):
    def test_check_before(self):
        code, out = self.run_cli("check", EXAMPLES / "before.json", "--blocklist", EXAMPLES / "blocklist.txt")
        self.assertEqual(code, 0, out)
        self.assertIn("redundant  eu.metrics.example.net", out)
        self.assertIn("obsolete   old-widget.example.org", out)

    def test_replay_catches_a_blocked_protected_host(self):
        code, out = self.run_cli("replay", EXAMPLES / "before.json", EXAMPLES / "after.json",
                                 EXAMPLES / "queries.csv", "--protected", EXAMPLES / "protected.txt")
        self.assertEqual(code, 1)
        self.assertIn("2 of 10 logged hosts change verdict", out)
        self.assertIn("protected host ocsp.example.net is blocked by example.net", out)
        self.assertNotIn("login.example.net is blocked", out)

    def test_rule_limit(self):
        code, out = self.run_cli("check", EXAMPLES / "before.json", "--limit", 3)
        self.assertEqual(code, 1)
        self.assertIn("over the limit of 3", out)

    def test_log_without_blocks_warns(self):
        path = Path(self.tmp.name, "log.csv")
        path.write_text("question,action\nexample.com,3\n")
        code, out = self.run_cli("log", path)
        self.assertEqual(code, 0)
        self.assertIn("no blocked queries", out)

    def test_wrong_csv(self):
        path = Path(self.tmp.name, "log.csv")
        path.write_text("a,b\n1,2\n")
        self.assertEqual(self.run_cli("log", path)[0], 2)


if __name__ == "__main__":
    unittest.main()
