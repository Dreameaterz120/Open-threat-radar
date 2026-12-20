import calendar
import csv
import html
import io
import json
import os
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote

import feedparser


THREATFOX_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv"

THREATFOX_COLUMNS = [
    "first_seen",
    "ioc_id",
    "ioc_value",
    "ioc_type",
    "threat_type",
    "malware_id",
    "malware_alias",
    "malware",
    "last_seen",
    "confidence",
    "is_compromised",
    "reference",
    "tags",
    "anonymous",
    "reporter",
]


def fetch_threatfox():
    key = os.environ.get("THREATFOX_AUTH_KEY", "").strip()
    if not key:
        raise RuntimeError("Missing THREATFOX_AUTH_KEY")

    # The export URL contains a secret. Never log the URL or raw exceptions.
    try:
        request = urllib.request.Request(
            THREATFOX_URL.format(key=quote(key, safe="")),
            headers={"User-Agent": "OpenThreatRadar/0.2"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            content = response.read().decode("utf-8-sig", errors="replace")
    except HTTPError as exc:
        raise RuntimeError(f"ThreatFox download failed (HTTP {exc.code})") from None
    except Exception:
        raise RuntimeError("ThreatFox download failed") from None

    data_lines = [
        line
        for line in content.splitlines()
        if line.strip() and not line.startswith("#")
    ]

    records = []

    for row in csv.reader(
        io.StringIO("\n".join(data_lines)),
        skipinitialspace=True,
    ):
        values = [value.strip() for value in row]

        if len(values) != len(THREATFOX_COLUMNS):
            continue

        record = dict(zip(THREATFOX_COLUMNS, values))

        try:
            record["confidence"] = int(record["confidence"])
        except ValueError:
            record["confidence"] = 0

        records.append(record)

    if not records:
        raise RuntimeError("ThreatFox returned no usable CSV records")

    return records


def clean_summary(value):
    value = html.unescape(str(value or ""))
    value = re.sub(r"<[^>]+>", " ", value)
    value = re.sub(r"\s+", " ", value).strip()

    if len(value) > 360:
        value = value[:357].rstrip() + "..."

    return value


def fetch_research_feeds():
    configuration = json.loads(
        Path("sources.json").read_text(encoding="utf-8")
    )

    articles = []
    errors = []
    seen = set()

    for source in configuration.get("research_feeds", []):
        source_name = source["name"]

        try:
            parsed = feedparser.parse(
                source["url"],
                request_headers={"User-Agent": "OpenThreatRadar/0.2"},
            )

            if not parsed.entries:
                errors.append(f"{source_name}: no entries returned")
                continue

            for entry in parsed.entries[:10]:
                title = str(
                    entry.get("title", "Untitled report")
                ).strip()

                link = str(entry.get("link", "")).strip()
                unique_key = link or f"{source_name}:{title}"

                if unique_key in seen:
                    continue

                seen.add(unique_key)

                published = (
                    entry.get("published")
                    or entry.get("updated")
                    or "Publication date unavailable"
                )

                parsed_date = (
                    entry.get("published_parsed")
                    or entry.get("updated_parsed")
                )

                timestamp = (
                    calendar.timegm(parsed_date)
                    if parsed_date
                    else 0
                )

                articles.append(
                    {
                        "title": title,
                        "link": link,
                        "published": published,
                        "timestamp": timestamp,
                        "summary": clean_summary(
                            entry.get("summary")
                            or entry.get("description")
                        ),
                        "source": source_name,
                        "category": source.get(
                            "category",
                            "Threat research",
                        ),
                    }
                )

        except Exception as error:
            errors.append(f"{source_name}: {error}")

    articles.sort(
        key=lambda article: article["timestamp"],
        reverse=True,
    )

    return articles, errors


def main():
    indicators = fetch_threatfox()
    articles, feed_errors = fetch_research_feeds()

    output_directory = Path("docs")
    output_directory.mkdir(exist_ok=True)

    radar_data = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "research": articles,
        "indicators": indicators,
        "feed_errors": feed_errors,
    }

    (output_directory / "data.json").write_text(
        json.dumps(
            radar_data,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    print(
        f"Snapshot generated with {len(articles)} reports "
        f"and {len(indicators)} indicators."
    )

    if feed_errors:
        print("Feed warnings:")

        for error in feed_errors:
            print(f"- {error}")


if __name__ == "__main__":
    main()
