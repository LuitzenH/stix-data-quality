"""Warninglists (MISP list.json or text) and false-positive checks for indicators."""

import bisect
import ipaddress
import json
import re
import urllib.parse
from pathlib import Path

from .constants import (
    BROAD_PREFIX,
    EMPTY_FILE_HASHES,
    HEX,
    PATTERN_HASH_KEY,
    RESERVED_DOMAINS,
    RESERVED_TLDS,
)
from .inputs import shown


class Warninglist:
    """Known values to warn about, loaded from local files (never downloaded).

    Sources:
      * MISP warninglists (list.json) - the list "type" is honoured:
          cidr       IP address/range match
          hostname   domain match including subdomains
          string     exact match on the full value
          substring  value contains the entry
          regex      regular expression search on the value
      * plain text files (one value per line, # comments): IPs/CIDRs match as
        ranges, hashes exactly, anything else as hostname incl. subdomains.
      * directories: every list.json and *.txt below it.
    Every match reports the list it came from.
    """

    # MISP lists that describe infrastructure attackers use a lot: a match is
    # worth a look, but it is not evidence that the indicator is benign.
    RISKY_LISTS = {
        # cloud, hosting and CDN ranges
        "akamai", "alibaba-cloud", "amazon-aws", "bunny-net", "cachefly", "cdn77", "cloudflare",
        "coreweave", "datacenter-ipv4", "datacenter-ipv6", "digitalocean", "fastly", "gcore",
        "google-gcp", "hetzner", "huawei-cloud", "ibm-cloud", "imperva", "leaseweb", "linode",
        "microsoft-azure", "microsoft-azure-china", "microsoft-azure-germany",
        "microsoft-azure-us-gov", "oracle-oci", "ovh-cluster", "rackspace", "scaleway",
        "stackpath", "sucuri", "tencent-cloud", "vultr", "zscaler",
        # anonymisation and abused services
        "dynamic-dns", "google-vpn", "icloud-private-relay", "tor-exit-nodes", "vpn-ipv4",
        "vpn-ipv6", "github", "link-in-bio", "lots-project", "public-ipfs-gateways",
        "url-shortener", "disposable-email", "personal-email-domains", "parking-domain",
        "parking-domain-ns", "telegram-ips", "salesforce", "smtp-sending-ips",
        "smtp-receiving-ips", "security-provider-blogpost",
        # very large top lists (contain abused domains)
        "tranco", "cisco_top1m", "cloudflare-top1m", "cloudflare-top500k", "cloudflare-top200k",
        "google-chrome-crux-1million", "netapi-top1m",
    }

    # Curated selection for --misp-warninglists: values that are (almost) never a
    # real indicator. Plus every research-scanner list (*-scanning, *-scanner).
    RECOMMENDED_MISP_LISTS = (
        "public-dns-v4", "public-dns-v6", "public-dns-hostname",
        "rfc1918", "rfc3849", "rfc5735", "rfc6598", "rfc6761", "ipv6-linklocal", "multicast",
        "empty-hashes", "common-ioc-false-positive", "ti-falsepositives", "nioc-filehash",
        "windows-binary-hashes", "eicar.com", "mozilla-CA", "mozilla-IntermediateCA",
        "crl-hostname", "crl-ip", "automated-malware-analysis", "captive-portals",
        "google", "microsoft", "microsoft-office365", "microsoft-win10-connection-endpoints",
        "microsoft-win11-connection-endpoints", "apple-domains",
        "sinkholes", "umbrella-blockpage-v4", "umbrella-blockpage-v6",
        "umbrella-blockpage-hostname", "shadowserver", "second-level-tlds", "tlds",
    )

    @classmethod
    def recommended_files(cls, repo):
        """list.json files of the curated selection in a misp-warninglists checkout."""
        root = Path(repo)
        lists = root / "lists" if (root / "lists").is_dir() else root
        if not lists.is_dir():
            raise FileNotFoundError(f"MISP warninglists directory not found: {shown(repo)}")
        names = list(cls.RECOMMENDED_MISP_LISTS) + sorted(
            d.name for d in lists.iterdir()
            if d.is_dir() and (d.name.endswith("-scanning") or d.name.endswith("-scanner")))
        found = [lists / n / "list.json" for n in names if (lists / n / "list.json").is_file()]
        missing = [n for n in names if not (lists / n / "list.json").is_file()]
        return found, missing

    def __init__(self):
        self.ranges = []        # [(list name, {4: [(start, end)], 6: [...]})]
        self.hostnames = {}     # domain -> list name (incl. subdomains)
        self.exact = {}         # value -> list name
        self.substrings = []    # [(substring, list name)]
        self.regexes = []       # [(compiled regex, list name)]
        self.sources = []
        self.risky = []

    @staticmethod
    def expand(paths):
        files = []
        for path in map(Path, paths):
            if path.is_dir():
                files.extend(sorted(path.rglob("list.json")))
                files.extend(sorted(path.rglob("*.txt")))
            elif path.is_file():
                files.append(path)
            else:
                raise FileNotFoundError(f"Warninglist not found: {shown(path)}")
        return files

    def load(self, path):
        path = Path(path)
        text = path.read_text(encoding="utf-8", errors="replace")
        kind, entries = None, None
        try:
            data = json.loads(text)
            if isinstance(data, dict) and isinstance(data.get("list"), list):
                kind = str(data.get("type", "string")).lower()
                entries = [str(x) for x in data["list"]]
                name = path.parent.name if path.name == "list.json" else path.stem
                title = data.get("name") or name
        except json.JSONDecodeError:
            pass
        if entries is None:  # plain text
            entries = [ln.split("#", 1)[0].strip() for ln in text.splitlines()]
            entries = [e for e in entries if e]
            name = title = path.name
        if name in self.RISKY_LISTS:
            self.risky.append(name)

        ranges = {4: [], 6: []}

        def add_range(entry):
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                return False
            ranges[net.version].append((int(net.network_address), int(net.broadcast_address)))
            return True

        for raw in entries:
            e = raw.strip().lower()
            if not e:
                continue
            if kind == "cidr":
                add_range(e)
            elif kind == "hostname":
                self.hostnames.setdefault(e.lstrip("*").lstrip("."), name)
            elif kind == "substring":
                self.substrings.append((e, name))
            elif kind == "regex":
                try:
                    self.regexes.append((re.compile(raw.strip(), re.I), name))
                except re.error:
                    pass
            elif kind is not None:  # MISP "string" (and unknown types): exact match
                self.exact.setdefault(e, name)
            elif add_range(e):  # plain text: auto-detect
                pass
            elif HEX.fullmatch(e) and len(e) in (32, 40, 64, 128):
                self.exact.setdefault(e, name)
            else:
                self.hostnames.setdefault(e.lstrip("*").lstrip("."), name)

        merged = {}
        for v in (4, 6):
            out = []
            for start, end in sorted(ranges[v]):
                if out and start <= out[-1][1] + 1:
                    out[-1] = (out[-1][0], max(out[-1][1], end))
                else:
                    out.append((start, end))
            merged[v] = out
        if merged[4] or merged[6]:
            self.ranges.append((name, merged))
        self.sources.append(f"{name} ({kind or 'text'}, {len(entries):,} entries) - {title}")

    def match_ip(self, net):
        start, end = int(net.network_address), int(net.broadcast_address)
        for name, merged in self.ranges:
            rng = merged[net.version]
            i = bisect.bisect_right(rng, (start, float("inf"))) - 1
            if i >= 0 and rng[i][0] <= start and end <= rng[i][1]:
                return name
        return None

    def match_domain(self, domain):
        parts = domain.split(".")
        for i in range(len(parts)):
            name = self.hostnames.get(".".join(parts[i:]))
            if name:
                return name
        return None

    def match_text(self, value):
        name = self.exact.get(value)
        if name:
            return name
        for sub, name in self.substrings:
            if sub in value:
                return name
        for rx, name in self.regexes:
            if rx.search(value):
                return name
        return None


def ip_category(net):
    """Reason why an address/network is not public, or None."""
    for attr, label in (("is_unspecified", "unspecified"), ("is_loopback", "loopback"),
                        ("is_link_local", "link-local"), ("is_multicast", "multicast"),
                        ("is_private", "private/documentation"), ("is_reserved", "reserved")):
        if getattr(net, attr, False):
            return label
    if not net.is_global:
        return "not globally routable"
    return None


def false_positive_checks(values, defer, wl):
    """values: [(pattern path, literal value)] from a STIX pattern."""
    def listed(loc, what, value, hit):
        defer("FP_WARNINGLIST", loc, f"{what} {value} is on warninglist '{hit}'")

    for path, val in values:
        low = path.lower()
        v = val.strip().lower()
        loc = f"pattern:{path}"
        net = None
        if low in ("ipv4-addr:value", "ipv6-addr:value"):
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                continue
        elif low in ("domain-name:value", "url:value", "email-addr:value"):
            if low == "url:value":
                try:
                    host = urllib.parse.urlsplit(v if "://" in v else f"http://{v}").hostname
                except ValueError:
                    host = None
            elif low == "email-addr:value":
                host = v.rsplit("@", 1)[-1] if "@" in v else None
            else:
                host = v
            if not host:
                continue
            host = host.strip("[]").rstrip(".")
            try:
                net = ipaddress.ip_network(host, strict=False)  # URL with IP host
            except ValueError:
                tld = host.rsplit(".", 1)[-1]
                if host in RESERVED_DOMAINS or tld in RESERVED_TLDS or \
                        any(host.endswith("." + d) for d in RESERVED_DOMAINS):
                    defer("FP_RESERVED_DOMAIN", loc, f"Reserved/special-use domain: {host}")
                elif wl:
                    hit = wl.match_domain(host) or wl.match_text(host)
                    if hit:
                        listed(loc, "Domain", host, hit)
                    elif v != host and (hit := wl.match_text(v)):
                        listed(loc, low.split("-")[0].split(":")[0].upper(), v, hit)
                continue
        else:
            if PATTERN_HASH_KEY.search(path):
                if v in EMPTY_FILE_HASHES:
                    defer("FP_EMPTY_FILE_HASH", loc, f"Hash of an empty file: {v}")
                elif wl and (hit := wl.match_text(v)):
                    listed(loc, "Hash", v, hit)
            continue
        reason = ip_category(net)
        shown = net.network_address if net.prefixlen == net.max_prefixlen else net
        if reason:
            defer("FP_NON_PUBLIC_IP", loc, f"{shown} is {reason}")
        elif net.prefixlen < BROAD_PREFIX[net.version]:
            defer("FP_BROAD_CIDR", loc,
                  f"{net} covers {net.num_addresses:,} addresses (prefix /{net.prefixlen})")
        elif wl and (hit := wl.match_ip(net) or wl.match_text(str(shown))):
            listed(loc, "IP", shown, hit)
