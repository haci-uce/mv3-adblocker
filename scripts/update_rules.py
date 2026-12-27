#!/usr/bin/env python3
"""
Hafif Reklam Engelleyici - Statik DNR Kural Derleyici

Resmi açık kaynak filtre listelerini (EasyList, EasyPrivacy, AdGuard Turkish)
indirir ve Chrome Manifest V3 declarativeNetRequest (DNR) formatına güvenli
biçimde dönüştürür.

Saf alan adı kurallarını Chrome'un yerel `requestDomains` özelliğiyle gruplayarak
100.000'e yakın alan adını sadece birkaç yüz kural içinde yüksek performansla
kapsar.

Kullanım:
    uv run scripts/update_rules.py
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT_DIR / "rules"

# Her requestDomains kuralında en fazla kaç alan adı gruplansın
DOMAIN_CHUNK_SIZE = 500

# Chrome MV3 garanti edilen statik kural sınırı: 30.000
SOURCES = [
    {
        "id": "ads",
        "name": "Reklamlar (EasyList)",
        "output": RULES_DIR / "ads.json",
        "max_rules": 12000,
        "urls": [
            "https://easylist.to/easylist/easylist.txt",
            "https://raw.githubusercontent.com/easylist/easylist/master/easylist/easylist_adservers.txt",
        ],
        "seed_domains": [
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "adnxs.com",
            "adsafeprotected.com",
            "amazon-adsystem.com",
            "criteo.com",
            "criteo.net",
            "taboola.com",
            "outbrain.com",
            "pubmatic.com",
            "rubiconproject.com",
            "openx.net",
            "2mdn.net",
            "moatads.com",
            "casalemedia.com",
            "advertising.com",
            "mediavine.com",
            "yieldmo.com",
            "sharethrough.com",
            "zedo.com",
            "adform.net",
            "popads.net",
            "popcash.net",
            "propellerads.com",
            "adsterra.com",
            "hilltopads.net",
            "clickadu.com",
            "exoclick.com",
            "juicyads.com",
            "monetag.com",
            "richads.com",
        ],
    },
    {
        "id": "privacy",
        "name": "İzleyiciler (EasyPrivacy)",
        "output": RULES_DIR / "privacy.json",
        "max_rules": 12000,
        "urls": [
            "https://easylist.to/easylist/easyprivacy.txt",
        ],
        "seed_domains": [
            "google-analytics.com",
            "googletagmanager.com",
            "scorecardresearch.com",
            "quantserve.com",
            "hotjar.com",
            "mixpanel.com",
            "omtrdc.net",
        ],
    },
    {
        "id": "turkish",
        "name": "Türkçe Filtreler (AdGuard TR)",
        "output": RULES_DIR / "turkish.json",
        "max_rules": 4000,
        "urls": [
            "https://filters.adtidy.org/extension/chromium/filters/13.txt",
            "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_13_Turkish/filter.txt",
        ],
        "seed_domains": [],
    },
]

RESOURCE_TYPE_MAP = {
    "script": "script",
    "image": "image",
    "stylesheet": "stylesheet",
    "object": "object",
    "xmlhttprequest": "xmlhttprequest",
    "xhr": "xmlhttprequest",
    "subdocument": "sub_frame",
    "ping": "ping",
    "websocket": "websocket",
    "media": "media",
    "font": "font",
    "other": "other",
}

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
PURE_DOMAIN_FILTER_RE = re.compile(r"^\|\|([a-z0-9.-]+)\^?$")
COSMETIC_MARKERS = ("##", "#@#", "#?#", "#%#", "#$#", "#@?#", "#@$#", "$$", "$@$")


def is_ascii(text: str) -> bool:
    return all(32 < ord(ch) < 127 for ch in text)


def download_list(urls: list[str]) -> str:
    last_error: Exception | None = None
    for url in urls:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "HafifReklamEngelleyici-RuleCompiler/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read().decode("utf-8", errors="replace")
                if len(data) > 100:
                    return data
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            print(f"  [uyarı] İndirilemedi ({url}): {exc}", file=sys.stderr)
    raise RuntimeError(f"Hiçbir kaynaktan liste indirilemedi: {last_error}")


def parse_domain_list(raw: str) -> tuple[list[str], list[str]] | None:
    included: list[str] = []
    excluded: list[str] = []
    for item in raw.split("|"):
        item = item.strip().lower()
        if not item:
            continue
        is_excluded = item.startswith("~")
        domain = item[1:] if is_excluded else item
        if not DOMAIN_RE.match(domain):
            return None
        if is_excluded:
            excluded.append(domain)
        else:
            included.append(domain)
    return included, excluded


def validate_url_filter(url_filter: str) -> bool:
    if not url_filter or len(url_filter) < 5:
        return False
    if not is_ascii(url_filter):
        return False
    if url_filter in ("*", "||", "||^", "|http://", "|https://"):
        return False
    # Regex kurallarını atla
    if url_filter.startswith("/") and url_filter.endswith("/") and len(url_filter) > 2:
        return False
    # Chrome DNR: ||* ve |* geçersiz; || sonrası alfanümerik karakter ile başlamalı
    if url_filter.startswith(("||*", "|*", "|||")) or url_filter.endswith("||"):
        return False
    if url_filter.startswith("||") and (len(url_filter) <= 2 or not url_filter[2].isalnum()):
        return False
    # Chrome DNR: || sadece başta olabilir, | sadece başta veya sonda olabilir
    stripped = url_filter
    if stripped.startswith("||"):
        stripped = stripped[2:]
    elif stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    if "|" in stripped:
        return False
    return True


def parse_abp_line(line: str) -> tuple[str, dict] | None:
    """
    Tek bir ABP/AdGuard satırını (kind, payload) ikilisine çevirir.
    kind:
      - "pure_domain_block": requestDomains altında gruplanabilir saf alan adı blok kuralı
      - "allow": istisna (@@) kuralı
      - "url_block": domain+yol veya genel URL desen blok kuralı
    """
    line = line.strip()
    if not line or line.startswith("!") or line.startswith("["):
        return None
    if any(marker in line for marker in COSMETIC_MARKERS):
        return None

    is_allow = line.startswith("@@")
    body = line[2:] if is_allow else line

    options_str = ""
    if "$" in body:
        parts = body.rsplit("$", 1)
        pattern, options_str = parts[0], parts[1]
    else:
        pattern = body

    pattern = pattern.strip()
    if not validate_url_filter(pattern):
        return None

    included_types: set[str] = set()
    excluded_types: set[str] = set()
    domain_type: str | None = None
    initiator_domains: list[str] = []
    excluded_initiator_domains: list[str] = []
    case_sensitive = False

    if options_str:
        for opt in options_str.split(","):
            opt = opt.strip()
            if not opt:
                continue
            opt_lower = opt.lower()

            if opt_lower in ("third-party", "3p"):
                domain_type = "thirdParty"
            elif opt_lower in ("~third-party", "1p", "first-party"):
                domain_type = "firstParty"
            elif opt_lower == "match-case":
                case_sensitive = True
            elif opt_lower.startswith("domain="):
                parsed = parse_domain_list(opt[7:])
                if parsed is None:
                    return None
                inc, exc = parsed
                initiator_domains.extend(inc)
                excluded_initiator_domains.extend(exc)
            elif opt_lower in RESOURCE_TYPE_MAP:
                included_types.add(RESOURCE_TYPE_MAP[opt_lower])
            elif opt_lower.startswith("~") and opt_lower[1:] in RESOURCE_TYPE_MAP:
                excluded_types.add(RESOURCE_TYPE_MAP[opt_lower[1:]])
            elif opt_lower == "important":
                continue
            else:
                # Karmaşık/riskli veya DNR'da desteklenmeyen seçenekleri güvenle atla
                return None

    # Chrome DNR: resourceTypes ve excludedResourceTypes birlikte kullanılamaz
    if included_types and excluded_types:
        return None

    # Saf alan adı kuralı mı? (||example.com^ ve initiatorDomains kısıtı yoksa requestDomains ile grupla)
    pure_match = PURE_DOMAIN_FILTER_RE.match(pattern.lower())
    if (
        not is_allow
        and pure_match
        and not initiator_domains
        and not excluded_initiator_domains
        and not case_sensitive
    ):
        domain = pure_match.group(1)
        if DOMAIN_RE.match(domain):
            base_condition: dict = {}
            if included_types:
                base_condition["resourceTypes"] = sorted(included_types)
            else:
                exc_types = set(excluded_types)
                exc_types.add("main_frame")
                base_condition["excludedResourceTypes"] = sorted(exc_types)
            if domain_type:
                base_condition["domainType"] = domain_type
            return "pure_domain_block", {"domain": domain, "base_condition": base_condition}

    condition: dict = {"urlFilter": pattern}
    if not is_allow:
        if included_types:
            condition["resourceTypes"] = sorted(included_types)
        else:
            excluded_types.add("main_frame")
            condition["excludedResourceTypes"] = sorted(excluded_types)
    else:
        if included_types:
            condition["resourceTypes"] = sorted(included_types)
        elif excluded_types:
            condition["excludedResourceTypes"] = sorted(excluded_types)

    if domain_type:
        condition["domainType"] = domain_type
    if initiator_domains:
        condition["initiatorDomains"] = sorted(set(initiator_domains))
    if excluded_initiator_domains:
        condition["excludedInitiatorDomains"] = sorted(set(excluded_initiator_domains))
    if case_sensitive:
        condition["isUrlFilterCaseSensitive"] = True

    if not is_allow and not pattern.startswith("||") and len(pattern) < 10:
        return None

    rule = {
        "priority": 2 if is_allow else 1,
        "action": {"type": "allow" if is_allow else "block"},
        "condition": condition,
    }
    return ("allow" if is_allow else "url_block"), rule


def rule_dedup_key(rule: dict) -> str:
    return json.dumps(
        {"action": rule["action"], "condition": rule["condition"]},
        sort_keys=True,
        separators=(",", ":"),
    )


def validate_ruleset(rules: list[dict], max_rules: int, name: str) -> None:
    if not rules:
        raise ValueError(f"{name}: Kural listesi boş!")
    if len(rules) > max_rules:
        raise ValueError(f"{name}: Kural sayısı limiti aşıyor ({len(rules)} > {max_rules})")

    seen_ids: set[int] = set()
    for rule in rules:
        rid = rule.get("id")
        if not isinstance(rid, int) or rid < 1 or rid in seen_ids:
            raise ValueError(f"{name}: Geçersiz veya yinelenen kural ID: {rid}")
        seen_ids.add(rid)

        cond = rule["condition"]
        if "resourceTypes" in cond and "excludedResourceTypes" in cond:
            raise ValueError(f"{name}: ID {rid} hem resourceTypes hem excludedResourceTypes içeriyor")
        if rule["action"]["type"] == "block":
            rtypes = cond.get("resourceTypes", [])
            if "main_frame" in rtypes:
                raise ValueError(f"{name}: ID {rid} main_frame engelliyor!")

        if "urlFilter" in cond:
            uf = cond["urlFilter"]
            if not uf or not is_ascii(uf):
                raise ValueError(f"{name}: ID {rid} geçersiz urlFilter: {uf!r}")
        elif "requestDomains" in cond:
            rdomains = cond["requestDomains"]
            if not rdomains or not all(DOMAIN_RE.match(d) for d in rdomains):
                raise ValueError(f"{name}: ID {rid} geçersiz requestDomains içeriyor")
        else:
            raise ValueError(f"{name}: ID {rid} ne urlFilter ne requestDomains içeriyor")


def compile_source(source: dict) -> dict[str, int]:
    print(f"İndiriliyor: {source['name']} ...")
    raw_text = download_list(source["urls"])

    # (base_condition_json) -> set of domains
    domain_groups: dict[str, set[str]] = defaultdict(set)
    base_conditions: dict[str, dict] = {}

    # Çekirdek alan adlarını ekle
    default_base = {"excludedResourceTypes": ["main_frame"]}
    default_base_key = json.dumps(default_base, sort_keys=True, separators=(",", ":"))
    base_conditions[default_base_key] = default_base
    for domain in source["seed_domains"]:
        domain_groups[default_base_key].add(domain.lower())

    allow_rules: list[dict] = []
    url_block_rules: list[dict] = []
    seen_rules: set[str] = set()

    for line in raw_text.splitlines():
        parsed = parse_abp_line(line)
        if parsed is None:
            continue
        kind, payload = parsed
        if kind == "pure_domain_block":
            bc = payload["base_condition"]
            bc_key = json.dumps(bc, sort_keys=True, separators=(",", ":"))
            base_conditions[bc_key] = bc
            domain_groups[bc_key].add(payload["domain"])
        else:
            key = rule_dedup_key(payload)
            if key in seen_rules:
                continue
            seen_rules.add(key)
            if kind == "allow":
                allow_rules.append(payload)
            else:
                url_block_rules.append(payload)

    # Gruplanmış alan adlarını DOMAIN_CHUNK_SIZE parçalarına bölerek DNR kurallarına çevir
    grouped_domain_rules: list[dict] = []
    total_domains = 0
    for bc_key in sorted(domain_groups.keys()):
        domains = sorted(domain_groups[bc_key])
        total_domains += len(domains)
        bc = base_conditions[bc_key]
        for i in range(0, len(domains), DOMAIN_CHUNK_SIZE):
            chunk = domains[i : i + DOMAIN_CHUNK_SIZE]
            cond = {"requestDomains": chunk, **bc}
            grouped_domain_rules.append(
                {
                    "priority": 1,
                    "action": {"type": "block"},
                    "condition": cond,
                }
            )

    max_rules = source["max_rules"]
    selected: list[dict] = []

    # 1. İstisna kuralları (site bozulmasını önler)
    selected.extend(allow_rules[: int(max_rules * 0.25)])
    # 2. Gruplanmış saf alan adı kuralları (en yüksek kapsam / en düşük kural maliyeti)
    remaining = max_rules - len(selected)
    selected.extend(grouped_domain_rules[:remaining])
    # 3. Domain+yol ve genel URL desen kuralları
    remaining = max_rules - len(selected)
    if remaining > 0:
        selected.extend(url_block_rules[:remaining])

    final_rules = [{"id": idx, **rule} for idx, rule in enumerate(selected, start=1)]
    validate_ruleset(final_rules, max_rules, source["name"])

    output_path: Path = source["output"]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(final_rules, separators=(",", ":"), ensure_ascii=True),
        encoding="utf-8",
    )

    size_kb = output_path.stat().st_size / 1024
    print(
        f"  -> {output_path.relative_to(ROOT_DIR)}: {len(final_rules)} DNR kuralı "
        f"({total_domains} alan adı + {len(url_block_rules)} URL deseni + {len(allow_rules)} istisna, "
        f"{size_kb:.0f} KB)"
    )
    return {
        "rules": len(final_rules),
        "domains": total_domains,
        "urlPatterns": min(len(url_block_rules), max(0, max_rules - len(allow_rules) - len(grouped_domain_rules))),
        "exceptions": min(len(allow_rules), int(max_rules * 0.25)),
    }


def main() -> int:
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    meta = {
        "updatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "rulesets": {},
        "totalRules": 0,
        "totalDomains": 0,
    }

    for source in SOURCES:
        stats = compile_source(source)
        meta["rulesets"][source["id"]] = stats
        meta["totalRules"] += stats["rules"]
        meta["totalDomains"] += stats["domains"]

    if meta["totalRules"] > 30000:
        raise ValueError(f"Toplam statik kural sayısı 30.000 sınırını aştı: {meta['totalRules']}")

    meta_path = RULES_DIR / "meta.json"
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(
        f"\nTamamlandı! Toplam {meta['totalRules']} statik DNR kuralı "
        f"({meta['totalDomains']} alan adı kapsanıyor, sınır: 30.000)."
    )
    print(f"Özet: {meta_path.relative_to(ROOT_DIR)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
