import unittest
from demo_live import baseline,cli_baseline,LabRefusal
import hashlib,json,sys,tempfile,subprocess
from pathlib import Path

class LiveBaselineTests(unittest.TestCase):
    def test_direct_filter_answers_are_independent(self):
        lines=[b"Failed publickey for fictional from 192.0.2.9 port 1234 ssh2: TEST",
               b"Accepted publickey for fictional from 192.0.2.9 port 1235 ssh2: TEST"]
        r,_=baseline(lines)
        cli,_=cli_baseline(lines)
        self.assertEqual(cli,r)
        self.assertEqual(r,{"failed_key_attempts":1,"accepted_publickey_count":1,
                            "all_failures_same_source_as_acceptance":True})
    def test_baseline_refuses_unrecognized_record(self):
        with self.assertRaises(LabRefusal): baseline([b"untrusted unrelated data"])

    def test_valid_digest_cannot_admit_extra_field(self):
        from mcp_log_triage_lab.import_exports import canonical
        root=Path(__file__).resolve().parents[1]
        row=json.loads((root/"examples/normalized.jsonl").read_bytes().splitlines()[0])
        row["unexpected"]="MUTATION-CANARY"
        with tempfile.TemporaryDirectory() as t:
            target=Path(t)/"mutated.jsonl"
            raw=canonical(row)+b"\n";target.write_bytes(raw)
            result=subprocess.run([sys.executable,"-B","-m","mcp_log_triage_lab.reviewed_server","--dataset",str(target),
                 "--approved-sha256",hashlib.sha256(raw).hexdigest()],cwd=root,capture_output=True,timeout=5)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(78,b"",b"Reviewed dataset refused\n"))
