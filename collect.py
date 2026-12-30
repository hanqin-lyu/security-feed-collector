"""Collect security news from a fixed list of feeds.

Keeps title, link and date only. Uses the Python standard library, no API keys.
"""
import html
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAX_WORKERS = 5
KEEP_DAYS = 60
DIGEST_DAYS = 14
DIGEST_MAX = 80  # per source; Patch Tuesday alone can add over 1,000 MSRC items
MAX_BYTES = 20_000_000
USER_AGENT = "security-feed-collector/1.0"


def clean(text):
    return re.sub(r"\s+", " ", html.unescape(text or "")).strip()


def parse_date(text):
    """Return an aware UTC datetime, or None if the text is not a date."""
    text = clean(text)
    if not text:
        return None
    try:
        value = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        try:
            value = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def parse_feed(raw):
    """Yield (title, link, date) from RSS or Atom."""
    for node in ET.fromstring(raw).iter():
        if node.tag.rsplit("}", 1)[-1] not in ("item", "entry"):
            continue
        found = {}
        for child in node:
            name = child.tag.rsplit("}", 1)[-1]
            if name == "link" and child.get("href"):
                if child.get("rel", "alternate") == "alternate":
                    found["link"] = child.get("href")
            elif name not in found:
                found[name] = "".join(child.itertext())
        date = found.get("pubDate") or found.get("published") or found.get("updated") or found.get("date")
        yield clean(found.get("title")), clean(found.get("link")), parse_date(date)


def parse_kev(raw):
    """Yield (title, link, date) from CISA's KEV JSON."""
    for v in json.loads(raw)["vulnerabilities"]:
        title = f"{v['cveID']} {v['vendorProject']} {v['product']}: {v['vulnerabilityName']}"
        yield clean(title), f"https://nvd.nist.gov/vuln/detail/{v['cveID']}", parse_date(v["dateAdded"])


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("feed is larger than the size limit")
    return raw


def load(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def digest(items, status, now):
    since = (now - timedelta(days=DIGEST_DAYS)).isoformat()
    lines = [
        f"# Security feed: last {DIGEST_DAYS} days",
        "",
        f"Updated {now:%Y-%m-%d %H:%M} UTC. Titles and links only; open the link before citing it.",
        "",
        "## Source status",
        "",
    ]
    for name, s in status.items():
        lines.append(f"- {name}: {'OK' if s['ok'] else 'FAILED, ' + s['error']} (last success: {s['last_success'] or 'never'})")
    for name in status:
        rows = [i for i in items if i["source"] == name and i["date"] >= since]
        lines += ["", f"## {name} ({len(rows)})", ""]
        for i in rows[:DIGEST_MAX]:
            title = i["title"].replace("[", "(").replace("]", ")")
            lines.append(f"- {i['date'][:10]} [{title}](<{i['link']}>)")
        if len(rows) > DIGEST_MAX:
            lines.append(f"- ...and {len(rows) - DIGEST_MAX} more in data/items.json")
    return "\n".join(lines) + "\n"


def read_source(source, fetch):
    parse = parse_kev if source.get("type") == "kev" else parse_feed
    entries = list(parse(fetch(source["url"])))
    if not any(title and link.startswith(("https://", "http://")) for title, link, _ in entries):
        raise ValueError("no usable items in feed")
    return entries


def main(fetch=fetch, root=ROOT, now=None):
    now = now or datetime.now(timezone.utc).replace(microsecond=0)
    config = load(root / "sources.json", None)
    keywords = re.compile(config["keywords"], re.IGNORECASE)
    data = root / "data"
    data.mkdir(exist_ok=True)
    old_status = load(data / "status.json", {})
    items = {(i["source"], i["link"]): i for i in load(data / "items.json", [])}
    cutoff = now - timedelta(days=KEEP_DAYS)
    status = {}

    # Fetch and parse concurrently, then merge in config order on the main thread.
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        results = [pool.submit(read_source, source, fetch) for source in config["sources"]]

    for source, result in zip(config["sources"], results):
        name = source["name"]
        previous = old_status.get(name, {}).get("last_success")
        try:
            entries = result.result()
            for title, link, date in entries:
                if not title or not link.startswith(("https://", "http://")):
                    continue
                if source.get("filter") and not keywords.search(title):
                    continue
                key = (name, link)
                if key in items:
                    items[key]["title"] = title
                    continue
                date = min(date or now, now)
                if date >= cutoff:
                    items[key] = {"source": name, "title": title, "link": link, "date": date.isoformat()}
            newest = max((d for _, _, d in entries if d), default=None)
            status[name] = {"ok": True, "error": "", "last_success": now.isoformat(),
                            "newest_item": newest.isoformat() if newest else None}
        except Exception as error:  # one bad source must not stop the others
            message = clean(f"{type(error).__name__}: {error}")[:200]
            status[name] = {"ok": False, "error": message, "last_success": previous,
                            "newest_item": old_status.get(name, {}).get("newest_item")}
        print(name, status[name])

    kept = sorted((i for i in items.values() if i["date"] >= cutoff.isoformat()),
                  key=lambda i: (i["date"], i["link"]), reverse=True)
    save(data / "items.json", kept)
    save(data / "status.json", status)
    (data / "latest.md").write_text(digest(kept, status, now), encoding="utf-8")
    # One blocked source is reported in status.json; only a total failure fails the run.
    return 0 if any(s["ok"] for s in status.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
