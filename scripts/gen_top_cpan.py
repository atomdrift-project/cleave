#!/usr/bin/env python3
"""Regenerate src/datasets/top-cpan-modules.yaml.

Entries are the modules the most CPAN distributions depend on, counted by
MetaCPAN over every latest release, plus EXTRA. Lookalikes are the modules
already on CPAN one edit from an entry.

A module first uploaded within NEW_DAYS is never added as a lookalike: a squat
is on CPAN too, and would exempt itself. Each is printed for review instead;
add an honest one to REVIEWED.

    python3 scripts/gen_top_cpan.py > src/datasets/top-cpan-modules.yaml
"""
import datetime
import gzip
import json
import sys
import urllib.request

API = "https://fastapi.metacpan.org/v1/release/_search"
INDEX = "https://www.cpan.org/modules/02packages.details.txt.gz"
MIN_DEPENDENTS = 100
# Below this, one edit reaches unrelated names (DBI, ABI, DBD).
MIN_LENGTH = 6
NEW_DAYS = 180
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-"

# Depended on by fewer distributions than MIN_DEPENDENTS, but used directly by
# programs that hold credentials, reach remote hosts or install packages.
EXTRA = [
    "App::cpanminus", "Bitcoin::Crypto", "Business::Stripe", "CPAN::Uploader",
    "Catalyst::Runtime", "Crypt::OpenSSL::RSA", "Crypt::SSLeay", "CryptX",
    "DBD::Pg", "DBD::mysql", "Dancer2", "Mail::Sender", "Net::Amazon::S3",
    "Net::LDAP", "Net::OpenSSH", "Net::SFTP::Foreign", "Net::SSH2",
    "Net::SSH::Perl", "libwww-perl",
]
# Modules checked by a person and found to be unrelated to the entry: new to
# CPAN, or not indexed there (Go::Select is an SPVM class).
REVIEWED = ["Archive::CAR", "Configd", "File::StatX", "Go::Select", "Logger"]
# Indexed misspellings of an entry, not packages with a name of their own.
NOT_LOOKALIKES = {"odern::Perl"}


def fetch(url, query=None):
    request = urllib.request.Request(
        url,
        data=None if query is None else json.dumps(query).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "gen-top-cpan/1.0"},
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def normalize(name):
    """The form src/typo_validator.rs compares names in."""
    return name.lower().replace("::", "-").replace("_", "-").replace(".", "-")


def one_edit(name):
    found = set()
    for i in range(len(name) + 1):
        head, tail = name[:i], name[i:]
        found.update(head + c + tail for c in ALPHABET)
        if tail:
            found.add(head + tail[1:])
            found.update(head + c + tail[1:] for c in ALPHABET)
        if len(tail) > 1:
            found.add(head + tail[1] + tail[0] + tail[2:])
    found.discard(name)
    return found


def dependents():
    """(module, number of latest releases depending on it), most first."""
    reply = json.loads(fetch(API, {
        "size": 0,
        "query": {"term": {"status": "latest"}},
        "aggs": {"deps": {
            "nested": {"path": "dependency"},
            "aggs": {"modules": {"terms": {"field": "dependency.module", "size": 2000}}},
        }},
    }))
    return [(b["key"], b["doc_count"]) for b in reply["aggregations"]["deps"]["modules"]["buckets"]]


def new_modules():
    since = datetime.date.today() - datetime.timedelta(days=NEW_DAYS)
    reply = json.loads(fetch(API, {
        "size": 5000,
        "_source": ["main_module", "provides"],
        "query": {"bool": {"must": [
            {"term": {"first": True}},
            {"range": {"date": {"gte": since.isoformat()}}},
        ]}},
    }))
    hits = reply["hits"]["hits"]
    if len(hits) >= 5000:
        sys.exit("too many new releases for one reply; lower NEW_DAYS")
    found = set()
    for hit in hits:
        provides = hit["_source"].get("provides") or []
        found.update([provides] if isinstance(provides, str) else provides)
        found.add(hit["_source"].get("main_module"))
    return found


def indexed_modules():
    text = gzip.decompress(fetch(INDEX)).decode("utf-8", "replace")
    return [line.split()[0] for line in text.split("\n\n", 1)[1].splitlines() if line.strip()]


def main():
    entries = {}
    for name, count in dependents():
        # Lowercase names are `perl` itself and pragmas, which ship with it.
        if count >= MIN_DEPENDENTS and len(name) >= MIN_LENGTH and not name[0].islower():
            entries.setdefault(normalize(name), name)
    for name in EXTRA:
        entries.setdefault(normalize(name), name)
    near = {edit: name for key, name in entries.items() for edit in one_edit(key)}

    new = new_modules()
    lookalikes, held = {}, []
    for name in sorted(set(indexed_modules()) | set(REVIEWED)):
        key = normalize(name)
        if key in entries or key not in near or name in NOT_LOOKALIKES:
            continue
        if name in new and name not in REVIEWED:
            held.append((name, near[key]))
        else:
            lookalikes.setdefault(key, name)

    print("# The Perl modules most CPAN distributions depend on, and a few that handle")
    print("# credentials, remote hosts or installs. Used by `is: {typo_of: top-cpan-modules}`.")
    print("# Written by scripts/gen_top_cpan.py; edit the lists there.")
    print("entries:")
    for name in sorted(entries.values()):
        print(f"  - {name}")
    print("# Modules already on CPAN one edit from an entry: never typos.")
    print("lookalikes:")
    for name in sorted(lookalikes.values()):
        print(f"  - {name}")
    print(f"{len(entries)} entries, {len(lookalikes)} lookalikes", file=sys.stderr)
    for name, entry in held:
        print(f"review: new module {name} is one edit from {entry}", file=sys.stderr)


if __name__ == "__main__":
    main()
