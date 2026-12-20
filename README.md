# Open Threat Radar

[Open the dashboard](https://dreameaterz120.github.io/Open-threat-radar/) · [Refresh status](https://github.com/Dreameaterz120/Open-threat-radar/actions/workflows/radar.yml)

An analyst workspace for investigating public threat intelligence with Microsoft Defender XDR and Splunk. Searches run in the browser. The dashboard has no access to your tenant or SIEM.

## Investigate a lead

1. Open **Indicators**. Filter by first seen, confidence, family, threat or indicator type. Search accepts defanged domains. The top cards describe the full snapshot. The chart and family ranking follow the filters.
2. Select a record. Review source, reporter, timestamps and tags. ThreatFox confidence is a source assessment. It does not measure local impact or the probability of compromise.
3. Choose KQL or SPL. Review values and scope before running the query in your environment. Replace `YOUR_INDEX` and check field mappings. URL pivots look for hosts, including subdomains, and require path verification in proxy logs. Unrecognized formats have no automatic query.
4. Validate the result against device history, process ancestry, user context and approved applications. Record evidence, false positives and coverage gaps before escalating. Export JSON includes the **original live indicators** for every filtered row.

## Hunt without a known indicator

The **Hunts** tab contains hypotheses for Office child processes, encoded PowerShell arguments and repeated connections from one device. Each includes a time window, two query templates and validation steps. Adjust thresholds to your baseline. Review results with the [Defender schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables) and your Splunk CIM mappings.

Use **Research** to search and filter publisher reports. Excerpts and articles belong to their original publishers.

## Data flow and operations

- `main.py` downloads the [ThreatFox recent export](https://threatfox.abuse.ch/export/) and reads the feeds listed in `sources.json`. The update workflow runs hourly at minute 17 UTC, subject to GitHub scheduling delays.
- GitHub Actions commits only `docs/data.json`. The static client in `docs/` reads the latest available snapshot on page load. Reload to refresh. The freshness warning appears after three hours. Times are UTC and the 24-hour chart uses first-seen timestamps relative to snapshot generation.
- A failed ThreatFox download stops publication. Individual feed errors appear in the dashboard. A successful data commit and a successful Pages deployment are separate checks. Verify that the published timestamp advances.
- The daily email workflow refreshes data independently and reads the same JSON schema. Configure repository secrets `THREATFOX_AUTH_KEY`, `EMAIL_USER`, `EMAIL_PASSWORD` and `EMAIL_TO` as required. Keep secrets out of source, generated files and logs.
- Review [abuse.ch terms](https://abuse.ch/terms-and-conditions/) and publisher terms before redistributing data. Never add internal telemetry to the public snapshot.

## Local preview and tests

Use Python 3.12 and Node 22.14 or newer. Previewing a checked-in snapshot requires no credentials or build step.

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory docs
```

Open [localhost](http://127.0.0.1:8000). Run the offline checks separately.

```sh
python -m py_compile main.py mailer.py
node --check docs/radar.js
node --test tests/queries.test.mjs
```

To generate fresh data locally, install the packages from `requirements.txt`, inject `THREATFOX_AUTH_KEY` through your environment and run `python main.py`. Only serve the public `docs/` directory.
