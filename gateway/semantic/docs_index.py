"""Deterministic docs reader: what do the repo's own docs say about a host, a zone or an IP block?

Repos often describe their infrastructure in prose ("Production runs on our own machines in the `helix.net`
zone. None of these are reachable from the internet", "## Things that are not ours", "shop.helix.net (our website)
is the one host in our zone that is public", "Address block 178.190.3.0/24 belongs to us").

We index every doc sentence by the hosts, zones, IPs and CIDR blocks it mentions and read the nearest cue word:
  internal cues -> 'internal'  (mask: it is the company's own system)
  public cues   -> 'public'    (leave alone: public website or somebody else's service)
A host-level statement beats a zone-level one ("our zone is private, except shop.helix.net").
Undecided values keep their doc sentences as snippets, which go into the Mellum2 prompt.
No model is involved here; it is regexes and word lists.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from pathlib import PurePosixPath

from preprocessing import rules as R

DOC_EXT = {".md", ".rst", ".txt", ".adoc", ".asciidoc", ".markdown", ".org"}
DOC_NAME = re.compile(r"(?i)readme|infra|network|hosts?|inventory|runbook|oncall|on-call|deploy|ops|architecture|"
                      r"topology|servers?|environments?|contributing|security")
TOKEN_RE = re.compile(r"(?<![\w.@/\-])(?:(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
                      r"[a-z]{2,24})(?![\w\-]|\.[a-z0-9])")
INTERNAL_CUES = re.compile(
    r"(?i)\b(?:internal(?:ly)?|intranet|private(?: zone| network| host)?|not (?:reachable|exposed|public|accessible)|"
    r"none of (?:these|them) (?:are|is) (?:reachable|public|exposed)|unreachable from|only reachable|vpn[- ]only|"
    r"behind (?:the )?(?:vpn|firewall)|our own (?:machines|servers|hosts|hardware|network|infrastructure)|"
    r"belongs? to us|(?:is|are) ours|we (?:own|run|operate)|our (?:servers?|machines|hosts?|network|infra\w*|"
    r"address(?:es)?|address block|block|range|subnet|gateway|vpn|database|db|cluster|bastion|backup)|on-prem\w*|"
    r"bastion|jump ?host|office vpn|vpn gateway|production (?:host|server|database|db)s?)\b")
PUBLIC_CUES = re.compile(
    r"(?i)\b(?:public(?:ly)?(?: website| site| page| api| endpoint| mirror| status page)?|status page|website|"
    r"run by others|operated by|they operate|third[- ]party|not ours|external (?:services?|vendors?|providers?)|"
    r"vendor|saas|example|documentation|docs site|marketing site|customer[- ]facing|meant to be reachable|"
    r"open to the internet|mirror(?:s|ed)?)\b")
HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$|^(.+)\n[=\-]{3,}\s*$", re.M)
CUE_WINDOW = 90          # max chars between a value and the cue that decides it


def is_doc(rel: str) -> bool:
    p = PurePosixPath(rel.replace("\\", "/"))
    return p.suffix.lower() in DOC_EXT or bool(DOC_NAME.search(p.stem))


def _cues(text: str):
    """[(start, end, 'internal'|'public')]; a public cue inside an internal one ('not public') is dropped."""
    internal = [(m.start(), m.end(), "internal") for m in INTERNAL_CUES.finditer(text)]
    public = [(m.start(), m.end(), "public") for m in PUBLIC_CUES.finditer(text)
              if not any(s <= m.start() < e for s, e, _ in internal)]
    return internal + public


def _nearest(cues, s: int, e: int):
    best, dist = None, CUE_WINDOW + 1
    for cs, ce, kind in cues:
        d = cs - e if cs >= e else (s - ce if ce <= s else 0)
        if d < dist:
            best, dist = kind, d
    return best


class DocsIndex:
    def __init__(self, files: dict[str, str]):
        self.host_votes = defaultdict(list)      # full host -> ['internal', ...]
        self.zone_votes = defaultdict(list)      # registered domain mentioned on its own -> votes
        self.ip_votes = defaultdict(list)
        self.net_votes = defaultdict(list)       # ip_network -> votes
        self.snippets = defaultdict(list)        # token or zone -> ["path: sentence", ...]
        for rel, text in files.items():
            if is_doc(rel) and len(text) < 2_000_000:
                self._read(rel, text)

    # ------------------------------------------------------------------ indexing
    def _read(self, rel: str, text: str):
        heading = ""
        heading_kind = None
        for line in text.split("\n"):
            hm = re.match(r"^\s{0,3}#{1,6}\s+(.+)$", line)
            if hm:
                heading = hm.group(1).strip()
                hc = _cues(heading)
                heading_kind = hc[0][2] if len({k for _, _, k in hc}) == 1 else None
                continue
            if len(line) > 2000:
                continue
            for sent in re.split(r"(?<=[.;!?])\s+(?=[A-Z0-9`*_\-(])|;\s+", line):
                toks = list(TOKEN_RE.finditer(sent))
                if not toks:
                    continue
                cues = _cues(sent)
                for m in toks:
                    tok = m.group(0)
                    kind = _nearest(cues, m.start(), m.end()) or heading_kind
                    snippet = f"{rel}: {sent.strip()[:220]}"
                    if re.match(r"^\d", tok):
                        self._ip(tok, kind, snippet)
                    else:
                        self._host(tok, kind, snippet)

    def _ip(self, tok: str, kind, snippet: str):
        try:
            if "/" in tok:
                net = ipaddress.ip_network(tok, strict=False)
                if kind:
                    self.net_votes[net].append(kind)
            else:
                ipaddress.ip_address(tok)
                if kind:
                    self.ip_votes[tok].append(kind)
        except ValueError:
            return
        if len(self.snippets[tok]) < 3:
            self.snippets[tok].append(snippet)

    def _host(self, tok: str, kind, snippet: str):
        labels = tok.split(".")
        if labels[-1] not in R.TLDS or labels[0] in R.TLDS:
            return
        zone = ".".join(labels[-2:])
        if kind:
            self.host_votes[tok].append(kind)
            if len(labels) == 2:
                self.zone_votes[tok].append(kind)
        for key in {tok, zone}:
            if len(self.snippets[key]) < 3 and snippet not in self.snippets[key]:
                self.snippets[key].append(snippet)

    # ------------------------------------------------------------------ queries
    @staticmethod
    def _decide(votes):
        return votes[0] if votes and len(set(votes)) == 1 else None

    def host_verdict(self, host: str):
        host = host.lower().rstrip(".")
        v = self._decide(self.host_votes.get(host, []))
        if v:
            return v
        labels = host.split(".")
        return self._decide(self.zone_votes.get(".".join(labels[-2:]), [])) if len(labels) >= 2 else None

    def ip_verdict(self, ip: str):
        base = ip.split("/")[0]
        v = self._decide(self.ip_votes.get(base, []))
        if v:
            return v
        try:
            a = ipaddress.ip_address(base)
        except ValueError:
            return None
        for net, votes in self.net_votes.items():
            if a in net:
                return self._decide(votes)
        return None

    def verdict(self, value: str):
        v = value.strip()
        return self.ip_verdict(v) if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}", v) else self.host_verdict(v)

    def snippets_for(self, value: str, n: int = 2) -> list[str]:
        v = value.strip().lower()
        out = list(self.snippets.get(v, []))
        labels = v.split(".")
        if len(out) < n and len(labels) >= 2 and not v[0].isdigit():
            out += [s for s in self.snippets.get(".".join(labels[-2:]), []) if s not in out]
        return out[:n]

    def internal_zones(self) -> list[str]:
        return [z for z, votes in self.zone_votes.items() if self._decide(votes) == "internal" and not R.is_public_host(z)]

    def internal_networks(self) -> list:
        return [n for n, votes in self.net_votes.items() if self._decide(votes) == "internal" and n.num_addresses <= 65536]

    def public_hosts(self) -> set[str]:
        return {h for h, votes in self.host_votes.items() if self._decide(votes) == "public"}
