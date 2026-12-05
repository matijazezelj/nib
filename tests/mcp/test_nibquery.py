"""Unit tests for mcp/nibquery.py: validation, quoting and output shaping (no backend needed)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "mcp"))
import nibquery as q  # noqa: E402


class Fake(q.Backend):
    def __init__(self, privacy="full"):
        super().__init__("http://x", privacy_mode=privacy)
        self.queries = []

    def logsql(self, query, limit=None):
        self.queries.append(query)
        return []


class Tests(unittest.TestCase):
    def test_quote(self):
        self.assertEqual(q.quote('a"b\\c'), '"a\\"b\\\\c"')
        with self.assertRaises(q.QueryError):
            q.quote("a\nb")

    def test_duration(self):
        self.assertEqual(q.parse_duration("15m", 86400)[:2], ("900s", 900))
        self.assertTrue(q.parse_duration("30d", 7 * 86400)[2])
        for bad in ("0h", "1y", "-1h", "1h OR *", "10"):
            with self.assertRaises(q.QueryError):
                q.parse_duration(bad, 86400)

    def test_retention(self):
        self.assertEqual(q.parse_retention("168h"), 7 * 86400)
        self.assertEqual(q.parse_retention("30d"), 30 * 86400)
        self.assertEqual(q.parse_retention("2w"), 14 * 86400)
        self.assertEqual(q.parse_retention("30"), 30 * 86400)

    def test_ip(self):
        self.assertEqual(q.parse_ip("::1"), "0000:0000:0000:0000:0000:0000:0000:0001")
        self.assertEqual(q.parse_ip(" 10.0.0.1 "), "10.0.0.1")
        with self.assertRaises(q.QueryError):
            q.parse_ip('10.0.0.1" OR *')

    def test_limit(self):
        self.assertEqual(q.parse_limit(None), q.DEFAULT_LIMIT)
        self.assertEqual(q.parse_limit(10**6), q.MAX_LIMIT)
        with self.assertRaises(q.QueryError):
            q.parse_limit(0)

    def test_shape(self):
        r = q.shape_row({"src_ip": "2001:db8::1", "http.url": "/a?b=c#d", "src_port": "80", "x": "", "_time": "t"},
                        ("_time", "src_ip", "http.url", "src_port", "x"), {"_time": "time"})
        self.assertEqual(r, {"time": "t", "src_ip": "2001:0db8:0000:0000:0000:0000:0000:0001", "http.url": "/a", "src_port": 80})

    def test_values_are_quoted_in_queries(self):
        b = Fake()
        q.tool_alerts(b, {"category": 'x" OR *', "src_ip": "10.0.0.1", "signature_id": 5, "max_severity": 2})
        qq = b.queries[0]
        self.assertIn('category:="x\\" OR *"', qq)
        self.assertIn('src_ip:="10.0.0.1"', qq)
        b.queries.clear()
        q.tool_alerts(b, {"src_ip": "2001:db8::1"})
        self.assertIn('(src_ip:="2001:0db8:0000:0000:0000:0000:0000:0001" OR src_ip:="2001:db8::1")', b.queries[0])
        self.assertIn('severity:in("1","2")', qq)

    def test_unknown_args_and_tools(self):
        b = Fake()
        with self.assertRaises(q.QueryError):
            q.call(b, "alerts", {"query": "*"})
        with self.assertRaises(q.QueryError):
            q.call(b, "drop_everything", {})

    def test_privacy_mode(self):
        b = Fake("alerts-only")
        for t in (q.tool_dns_top, q.tool_tls_fingerprints):
            self.assertEqual(t(b, {})["available"], False)
        self.assertEqual(q.tool_top_talkers(b, {"event_type": "dns"})["available"], False)
        self.assertEqual(b.queries, [])

    def test_specs(self):
        names = [n for n, _d, _s in q.tool_specs()]
        self.assertEqual(len(names), len(set(names)))
        for _n, _d, s in q.tool_specs():
            self.assertFalse(s["additionalProperties"])


if __name__ == "__main__":
    unittest.main()
