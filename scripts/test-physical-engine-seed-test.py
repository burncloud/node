"""Synthetic validation only; never starts a relay or shares a grant."""
import base64,json,runpy,unittest
from pathlib import Path
m=runpy.run_path(str(Path(__file__).with_name("physical-engine-seed-test.py")))
def tickets(routes, bad=False, different=False):
    lines=[]
    for i,(name,(size,pin)) in enumerate(m["PINS"].items()):
        v={"addr":{"id":str(i+1 if different else 1)*64,"addrs":routes},"cap":"f"*64,
           "content":{"digest":"sha256:"+("0"*64 if bad and i==0 else pin),"size":size}}
        lines.append("burncloud1_"+base64.urlsafe_b64encode(json.dumps(v).encode()).decode().rstrip("="))
    return ("\n".join(lines)+"\n").encode()
class Controls(unittest.TestCase):
    def test_reject_loopback_only_and_wrong_archives(self):
        with self.assertRaises(ValueError):
            m["validate_tickets"](tickets([{"Ip":"127.0.0.1:12345"}]))
        with self.assertRaises(ValueError):
            m["validate_tickets"](tickets([{"Relay":"https://synthetic.invalid/"}],bad=True))
        with self.assertRaises(ValueError):
            m["validate_tickets"](tickets([{"Relay":"https://synthetic.invalid/"}],different=True))
    def test_scope_and_redaction(self):
        raw=tickets([{"Relay":"https://synthetic.invalid/"},{"Ip":"127.0.0.1:12345"}])
        result=m["validate_tickets"](raw)
        self.assertEqual(len(result),2)
        self.assertTrue(all(x["global_direct_address_count"]==0 for x in result))
        self.assertNotIn("burncloud1_",json.dumps(result))
        self.assertNotIn("127.0.0.1",json.dumps(result))
if __name__=="__main__":unittest.main(verbosity=2)
