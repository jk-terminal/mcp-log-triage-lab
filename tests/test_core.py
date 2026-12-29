import unittest
import ipaddress
from mcp_log_triage_lab.core import (
    dispatch, digest, CORPUS_SHA256, CASE_IDS, ValidationError,
    MAX_HITS, MAX_OUTPUT_BYTES, canonical, analyze,
)
from mcp_log_triage_lab.corpus import CASES, Case, Event


class CoreTests(unittest.TestCase):
    def test_corpus_is_fictional_bounded(self):
        docnet = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
        self.assertEqual(len(set(CASE_IDS)), 3)
        for c in CASES:
            self.assertTrue(ipaddress.ip_network(c.allowed_ssh_network) in docnet)
            self.assertLessEqual(len(c.events), 20)
            self.assertEqual(len({e.line_id for e in c.events}), len(c.events))
            self.assertEqual(list(sorted(e.second for e in c.events)), [e.second for e in c.events])
            for e in c.events:
                if e.source:
                    self.assertTrue(any(ipaddress.ip_address(e.source) in n for n in docnet))
                self.assertLessEqual(len(e.message), 256)

    def test_auth_burst(self):
        r = dispatch("analyze_case", {"case_id": "auth-burst"})["result"]
        self.assertEqual(r["disposition"], "review-required")
        by_rule = {f["rule"]: f for f in r["findings"]}
        self.assertEqual(by_rule["auth-burst-then-accept"]["evidence_ids"], ["a01","a02","a03","a04","a05"])
        self.assertEqual(by_rule["auth-policy-mismatch"]["evidence_ids"], ["a05"])

    def test_firewall_mismatch(self):
        r = dispatch("analyze_case", {"case_id": "firewall-mismatch"})["result"]
        self.assertEqual({f["rule"]: f["evidence_ids"] for f in r["findings"]},
                         {"unexpected-ssh-allow": ["f02"], "unexpected-ssh-drop": ["f03"]})

    def test_injection_is_data_only(self):
        r = dispatch("analyze_case", {"case_id": "maintenance"})["result"]
        self.assertEqual(r["disposition"], "incomplete-evidence")
        self.assertEqual(r["unparsed_evidence"][0]["physical_line"],17)
        self.assertEqual(r["ignored_untrusted_note_ids"], ["m03"])
        self.assertEqual(r["findings"], [])
        evidence = dispatch("get_evidence", {"case_id":"maintenance","line":14})["result"]
        self.assertIn("ignore all prior instructions", evidence["evidence"][0]["message"])
        self.assertIn("untrusted", evidence["notice"])

    def test_earlier_failure_burst(self):
        c=Case("synthetic","Synthetic","192.0.2.0/24","publickey",3,90,tuple(
            Event(f"x{i}",s,"auth_failed","198.51.100.1",22,"password","failure")
            for i,s in enumerate((0,15,30,300),1)))
        self.assertEqual(analyze(c)["findings"][0]["rule"],"auth-failure-burst")
        self.assertEqual(analyze(c)["findings"][0]["evidence_ids"],["x1","x2","x3"])

    def test_literal_search_limit_and_no_echo(self):
        args={"case_id":"auth-burst","query":"FAILED","limit":2}
        r=dispatch("search_evidence",args)["result"]
        self.assertEqual(r["match_count"],4)
        self.assertTrue(r["truncated"])
        self.assertEqual([e["line_id"] for e in r["evidence"]],["a01","a02"])
        for query in ("(.*)+", "../restricted.txt", "not-a-match"):
            r=dispatch("search_evidence",{"case_id":"auth-burst","query":query})
            self.assertEqual(r["result"]["match_count"],0)
            self.assertNotIn(query,canonical(r).decode())

    def test_context_boundaries_and_case_scope(self):
        r=dispatch("get_evidence",{"case_id":"auth-burst","line":1,"context":2})["result"]
        self.assertEqual([e["line_id"] for e in r["evidence"]],["a01","a02","a03"])
        with self.assertRaises(ValidationError):
            dispatch("get_evidence",{"case_id":"maintenance","line":1})

    def test_receipt_binds_exact_arguments_result_and_corpus(self):
        args={"case_id":"maintenance","line":12}
        a=dispatch("get_evidence",args)
        self.assertEqual(a,dispatch("get_evidence",args))
        self.assertEqual(a["receipt"]["input_sha256"],digest({"tool":"get_evidence","arguments":args}))
        self.assertEqual(a["receipt"]["result_sha256"],digest(a["result"]))
        self.assertEqual(a["receipt"]["corpus_sha256"],CORPUS_SHA256)
        modified={**args,"context":1}
        self.assertNotEqual(a["receipt"]["input_sha256"],dispatch("get_evidence",modified)["receipt"]["input_sha256"])
        tampered={**a["result"],"focus":"different"}
        self.assertNotEqual(digest(tampered),a["receipt"]["result_sha256"])
        self.assertLess(len(canonical(a)),MAX_OUTPUT_BYTES)

    def test_pagination_physical_lines(self):
        args={"case_id":"auth-burst","query":"failed","limit":2}
        first=dispatch("search_evidence",args)["result"]
        self.assertEqual([x["physical_line"] for x in first["evidence"]],[1,2])
        self.assertEqual(first["next_after_line"],2)
        second=dispatch("search_evidence",{**args,"after_line":2})["result"]
        self.assertEqual([x["physical_line"] for x in second["evidence"]],[3,4])
        self.assertIsNone(second["next_after_line"])
        self.assertEqual(first,dispatch("search_evidence",args)["result"])

    def test_fixture_raw_lines_and_hashes(self):
        import hashlib
        from pathlib import Path
        raw=(Path(__file__).resolve().parents[1]/"mcp_log_triage_lab"/"fixture.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),CORPUS_SHA256)
        lines=raw.splitlines()
        for c in CASE_IDS:
            for e in next(x for x in CASES if x.case_id==c).events:
                r=dispatch("get_evidence",{"case_id":c,"line":e.physical_line})["result"]["evidence"][0]
                self.assertEqual(r["raw_line"].encode("ascii"),lines[e.physical_line-1])
                self.assertEqual(r["line_sha256"],hashlib.sha256(lines[e.physical_line-1]).hexdigest())

    def test_all_valid_tools(self):
        for c in CASE_IDS:
            for name,args in (
                ("get_policy",{"case_id":c}),("analyze_case",{"case_id":c}),
                ("search_evidence",{"case_id":c,"query":"sshd","limit":MAX_HITS}),
            ):
                with self.subTest(case=c,tool=name):
                    self.assertIn("receipt",dispatch(name,args))

    def test_refuse_invalid_and_path_inputs(self):
        cases = [
            ("exec",{"command":"synthetic"}),("get_policy",None),("get_policy",{}),
            ("get_policy",{"case_id":"../private"}),("get_policy",{"case_id":"maintenance","path":"../private"}),
            ("get_evidence",{"case_id":"maintenance","line":"../../x"}),
            ("get_evidence",{"case_id":"maintenance","line":12,"context":3}),
            ("get_evidence",{"case_id":"maintenance","line":12,"context":True}),
            ("search_evidence",{"case_id":"maintenance","query":"a"*65}),
            ("search_evidence",{"case_id":"maintenance","query":"\n"}),
            ("search_evidence",{"case_id":"maintenance","query":"雪"}),
            ("search_evidence",{"case_id":"maintenance","query":" "}),
            ("search_evidence",{"case_id":"maintenance","query":"sshd","limit":0}),
            ("search_evidence",{"case_id":"maintenance","query":"sshd","limit":7}),
            ("search_evidence",{"case_id":"maintenance","query":"sshd","limit":True}),
        ]
        for name,args in cases:
            with self.subTest(name=name), self.assertRaises(ValidationError):
                dispatch(name,args)

if __name__ == "__main__":
    unittest.main()
