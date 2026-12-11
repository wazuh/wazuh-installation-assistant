# Old alerts and archives

The import loads your Wazuh 4.x alerts (and archives, when Wazuh 4.x had them) into Wazuh 5.0.0. You can read them in the
Wazuh 5.0.0 dashboard: the import's report says where to look. Three names stand for the same old alerts:

- the indices: one a month, `wazuh-legacy-4x-alerts-YYYY.MM` (for example `wazuh-legacy-4x-alerts-2026.10`);
- the alias over them: `wazuh-findings-v5-legacy-4x`;
- the index pattern to read them in Discover: `wazuh-findings-v5*-legacy-4x` (it also covers the alerts of cloud
  services, when Wazuh 4.x had them).

The archives get the index pattern `wazuh-legacy-4x-archives-*`, to read them in Discover. Only the archive indices of
the Wazuh 4.x indexer are carried, not the files in `/var/ossec/logs/archives` on the manager: keep those yourself if
you need them.

Every alert index of the file is loaded, whatever its name: a daily index into its month, a monthly one
(`wazuh-alerts-4.x-2026.10`, from a Filebeat rotation by month) into that month, and one whose name has no date into
the month of its newest alert. The screen, the report and the count check give the same number. An index the import
still cannot place is named, with its count and why, and never counted as loaded.

## Top-N tables can list other rows

The old alerts on Wazuh 5.0.0 are the same as on Wazuh 4.x: the same count for every day, agent, rule and value. But
a "top 10" table (a terms aggregation, such as "attackers by source IP") can show other rows after the migration, and
other counts from its third or fourth row on. Such a table is an estimate on both versions: each index gives its own
top list and the dashboard adds them up. Wazuh 4.x kept the alerts in one index a day, and Wazuh 5.0.0 keeps the old
alerts in one index a month, so the estimates differ. An exact count of one value (a filter on it, for example
`legacy.alert.data.srcip: 203.0.113.7`) gives the same number on both. Nothing was lost.

## How long they are kept

The import keeps the old alerts as long as Wazuh 4.x kept them, counted from the newest day of each month. Its last
lines say when the oldest month is deleted. When Wazuh 4.x deleted none, the import keeps every month.

A month already older than that is not loaded. The import says so, with how many alerts it left out, on the old
alerts' own line:

```
  Old alerts    done (97,515; 4,691 older than the retention (90 days) were not loaded)
```

To load them, run the same import again with a longer time:

```
sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg --alerts-retention 400d
```

For the archives, use `--archives-retention` the same way. A time is a whole number of days followed by `d`, at least
`1d`, for example `400d`. Any other value is refused before anything is loaded.

- The time you give applies to every old month on Wazuh 5.0.0, the ones loaded before included.
- Later imports keep it without the option.
- To go back to the Wazuh 4.x time, give it again, for example `--alerts-retention 90d`.
- Alerts already loaded are not loaded twice.
- When Wazuh 4.x deleted none (no retention policy, which is common), the import loads every month and keeps it, as
  Wazuh 4.x did, and says so. Nothing loaded is deleted. To delete them after a time, give one, for example
  `--alerts-retention 365d`. The import checks the disk and the shards for every month it loads, before it loads
  anything; a month the retention leaves out is not counted. When they do not fit, it says what to change: the
  indexer's `cluster.max_shards_per_node`, more disk, or a shorter `--alerts-retention`.
- A month that someone put under a retention rule of their own on Wazuh 5.0.0 keeps it. The import says so in one line
  and does not change it.

## When a new time takes effect

The Wazuh 5.0.0 indexer applies a new time to the months loaded before at its own next check of each month, about every
5 minutes. This is also true when that check has not come yet for a month the import before just loaded. The import
says how many months get it "within a few minutes".

An import with the same time as before changes nothing and says nothing more about it, also a few minutes after the
one before. When the oldest month is deleted within a week, the import says so on a line of its own, with the option
that keeps it longer.
