# security-feed-collector

Collects security news from a fixed list of trusted sources every 6 hours and stores it as plain files. I use it as the shared input for my fortnightly security briefings.

## Output

- `data/latest.md`: the last 14 days, grouped by source, with source status
- `data/items.json`: the last 60 days (source, title, link, date)
- `data/status.json`: whether each source could be read, and when it last worked

Only titles, links and dates are stored. Open the link before citing anything.

## Sources

Up to five feeds are fetched and parsed concurrently. Results are merged in configuration order.

Edit `sources.json` to add or remove a feed. Sources with `"filter": true` publish general news, so only titles matching `keywords` are kept.

## Security

- No API keys or stored secrets
- The workflow token can only write to this repository's contents
- The one third-party action is pinned to a commit SHA
- Python standard library only, so there are no packages to install
- One blocked source does not stop the others; it is reported in `data/status.json`

## Run locally

```bash
python3 -m unittest discover -s tests
python3 collect.py
```
