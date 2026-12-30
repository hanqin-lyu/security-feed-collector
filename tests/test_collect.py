import json
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collect

NOW = datetime(2026, 12, 25, 4, 0, tzinfo=timezone.utc)


def rss(*items):
    body = "".join(f"<item><title>{t}</title><link>{l}</link><pubDate>{d}</pubDate></item>" for t, l, d in items)
    return f"<rss><channel>{body}</channel></rss>".encode()


FEEDS = {
    "a": rss(("Bank hit by cyber attack", "https://x/1", "Thu, 24 Dec 2026 08:00:00 +1100"),
             ("Cricket score", "https://x/2", "Thu, 24 Dec 2026 08:00:00 +1100"),
             ("Old hack", "https://x/3", "Mon, 01 Jun 2026 08:00:00 +0000"),
             ("Bad link hack", "javascript:alert(1)", "Thu, 24 Dec 2026 08:00:00 +0000")),
    "k": json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-1", "vendorProject": "V", "product": "P",
                                          "vulnerabilityName": "Bug", "dateAdded": "2026-12-23"}]}).encode(),
}


class CollectTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "sources.json").write_text(json.dumps({"keywords": "cyber|hack", "sources": [
            {"name": "News", "url": "a", "filter": True},
            {"name": "KEV", "url": "k", "type": "kev"},
            {"name": "Blocked", "url": "b"}]}))

    def fetch(self, url):
        if url not in FEEDS:
            raise urllib.error.HTTPError(url, 403, "Forbidden", None, None)
        return FEEDS[url]

    def read(self, name):
        return json.loads((self.root / "data" / name).read_text())

    def test_filters_and_reports(self):
        self.assertEqual(collect.main(self.fetch, self.root, NOW), 0)
        self.assertEqual({i["link"] for i in self.read("items.json")},
                         {"https://x/1", "https://nvd.nist.gov/vuln/detail/CVE-2026-1"})
        self.assertFalse(self.read("status.json")["Blocked"]["ok"])
        self.assertIn("Blocked: FAILED", (self.root / "data/latest.md").read_text())

    def test_keeps_items_that_left_the_feed(self):
        collect.main(self.fetch, self.root, NOW)
        new = {**FEEDS, "a": rss(("New hack", "https://x/9", "Fri, 25 Dec 2026 01:00:00 +0000"))}
        collect.main(lambda u: new[u] if u in new else self.fetch(u), self.root, NOW)
        links = [i["link"] for i in self.read("items.json")]
        self.assertIn("https://x/1", links)
        self.assertIn("https://x/9", links)
        self.assertEqual(len(links), len(set(links)))

    def test_total_failure_fails_the_run(self):
        self.assertEqual(collect.main(lambda u: self.fetch("b"), self.root, NOW), 1)

    def test_bounded_parallel_fetch(self):
        barrier = threading.Barrier(2, timeout=5)
        threads = set()
        lock = threading.Lock()

        def fetch(url):
            with lock:
                threads.add(threading.get_ident())
            if url in ("a", "k"):
                barrier.wait()
            return self.fetch(url)

        with patch.object(collect, "MAX_WORKERS", 2):
            collect.main(fetch, self.root, NOW)
        self.assertEqual(len(threads), 2)
        status = self.read("status.json")
        self.assertEqual(list(status), ["News", "KEV", "Blocked"])
        self.assertEqual([s["ok"] for s in status.values()], [True, True, False])

    def test_unusable_feed_is_reported(self):
        invalid = rss(("Example", "/relative", "2026-12-24"))
        self.assertEqual(collect.main(lambda url: invalid, self.root, NOW), 1)
        self.assertIn("no usable items", self.read("status.json")["News"]["error"])

    def test_atom(self):
        raw = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>T</title>
        <link rel="alternate" href="https://x/a"/><updated>2026-12-24T00:00:00Z</updated></entry></feed>"""
        self.assertEqual(list(collect.parse_feed(raw))[0][:2], ("T", "https://x/a"))


if __name__ == "__main__":
    unittest.main()
