#!/usr/bin/env python3
#
# Usage:
#   python3 fetch.py [options] [output_file]
#
#   Options:
#     -d, --device <codename>   Target a specific device codename (e.g. blazer)
#     -m, --model  <model>      Target a specific model name (e.g. "Pixel 10 Pro")
#     -r, --random              Pick a random device instead of first match
#     -v, --verbose             Print verbose HTTP info
#     -h, --help                Show this help
#

import argparse
import json
import random
import re
import sys
import urllib.request
import urllib.error
from typing import Optional

GOOGLE_URL   = "https://developer.android.com"
DEFAULT_OUT  = "pif.json"
FETCH_RANGE  = "bytes=0-8191"

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 17; Pixel 10 Pro) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/125.0.0.0 Mobile Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.9",
}

CODENAME_MAP: dict[str, str] = {
    # Pixel 6 series
    "oriole":    "Pixel 6",
    "raven":     "Pixel 6 Pro",
    "bluejay":   "Pixel 6a",
    # Pixel 7 series
    "panther":   "Pixel 7",
    "cheetah":   "Pixel 7 Pro",
    "lynx":      "Pixel 7a",
    "tangorpro": "Pixel Tablet",
    "felix":     "Pixel Fold",
    # Pixel 8 series
    "shiba":     "Pixel 8",
    "husky":     "Pixel 8 Pro",
    "akita":     "Pixel 8a",
    # Pixel 9 series
    "tokay":     "Pixel 9",
    "caiman":    "Pixel 9 Pro",
    "komodo":    "Pixel 9 Pro XL",
    "comet":     "Pixel 9 Pro Fold",
    "tegu":      "Pixel 9a",
    # Pixel 10 series
    "frankel":   "Pixel 10",
    "blazer":    "Pixel 10 Pro",
    "mustang":   "Pixel 10 Pro XL",
    "rango":     "Pixel 10 Pro Fold",
    "stallion":  "Pixel 10a",
}

SDK_MAP: dict[str, str] = {
    "oriole": "31", "raven": "31", "bluejay": "32",
    "panther": "33", "cheetah": "33", "lynx": "33",
    "tangorpro": "33", "felix": "33",
    "shiba": "34", "husky": "34", "akita": "35",
    "tokay": "35", "caiman": "35", "komodo": "35",
    "comet": "35", "tegu": "36",
    "frankel": "36", "blazer": "36", "mustang": "36",
    "rango": "36", "stallion": "36",
}

VERBOSE = False

def log(msg: str)  -> None: print(f"[INFO]  {msg}", file=sys.stderr)
def warn(msg: str) -> None: print(f"[WARN]  {msg}", file=sys.stderr)
def die(msg: str)  -> None:
    print(f"[ERROR] {msg}", file=sys.stderr)
    sys.exit(1)

def http_get(url: str, extra_headers: Optional[dict] = None) -> Optional[str]:
    """Fetch URL as text. Returns None on failure."""
    req = urllib.request.Request(url, headers={**HEADERS, **(extra_headers or {})})
    try:
        if VERBOSE:
            log(f"GET {url}")
        with urllib.request.urlopen(req, timeout=20) as resp:
            charset = resp.headers.get_content_charset("utf-8")
            return resp.read().decode(charset, errors="replace")
    except urllib.error.HTTPError as e:
        warn(f"HTTP {e.code}: {url}")
    except urllib.error.URLError as e:
        warn(f"URLError: {url} — {e.reason}")
    except Exception as e:
        warn(f"Error fetching {url}: {e}")
    return None


def http_get_bytes(url: str, byte_range: str = FETCH_RANGE) -> Optional[bytes]:
    """Fetch a byte range from URL. Returns None on failure."""
    req = urllib.request.Request(url, headers={**HEADERS, "Range": byte_range})
    try:
        if VERBOSE:
            log(f"GET (range {byte_range}) {url}")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        warn(f"HTTP {e.code} (range): {url}")
    except Exception as e:
        warn(f"Error fetching range {url}: {e}")
    return None

_PRINTABLE_RE = re.compile(rb'[ -~]{4,}')

def extract_strings(data: bytes) -> list[str]:
    """Mimic `strings` — extract printable ASCII sequences >= 4 chars."""
    return [m.decode("ascii", errors="ignore") for m in _PRINTABLE_RE.findall(data)]

def parse_ota_metadata(raw: bytes) -> dict[str, str]:
    """
    Extract PIF-relevant fields from the first N bytes of an OTA zip.
    OTA comment block format (in EOCD area):
        post-build=google/blazer_beta/blazer:17/CP21.260306.017/...
        security-patch-level=2026-03-05
    """
    strings = extract_strings(raw)
    full_text = "\n".join(strings)

    result: dict[str, str] = {}

    m = re.search(r'post-build=([^\r\n]+)', full_text)
    if m:
        result["fingerprint"] = m.group(1).strip()

    if "fingerprint" not in result:
        m = re.search(r'(google/[a-z_]+/[^:\s]+:\d+/[^:\s]+:[^/\s]+/[^\s]+)', full_text)
        if m:
            result["fingerprint"] = m.group(1).strip()

    m = re.search(r'security-patch-level=(\d{4}-\d{2}-\d{2})', full_text)
    if m:
        result["security_patch"] = m.group(1).strip()

    return result


def parse_fingerprint(fp: str) -> dict[str, str]:
    """
    Decompose a fingerprint into its sub-fields.
    Format: brand/product/device:release/id/incremental:type/tags
    """
    fields: dict[str, str] = {}
    try:
        m = re.match(
            r'^(?P<brand>[^/]+)'
            r'/(?P<product>[^/]+)'
            r'/(?P<device>[^:]+)'
            r':(?P<release>[^/]+)'
            r'/(?P<id>[^/]+)'
            r'/(?P<incremental>[^:]+)'
            r':(?P<type>[^/]+)'
            r'/(?P<tags>.+)$',
            fp,
        )
        if m:
            fields = m.groupdict()
        else:
            parts = fp.split("/")
            fields["brand"]       = parts[0] if len(parts) > 0 else ""
            fields["product"]     = parts[1] if len(parts) > 1 else ""
            raw_dev               = parts[2] if len(parts) > 2 else ""
            fields["device"]      = raw_dev.split(":")[0]
            fields["release"]     = raw_dev.split(":")[1] if ":" in raw_dev else ""
            fields["id"]          = parts[3] if len(parts) > 3 else ""
            raw_inc               = parts[4] if len(parts) > 4 else ""
            fields["incremental"] = raw_inc.split(":")[0]
            tail                  = raw_inc.split(":")[1] if ":" in raw_inc else ""
            tail_parts            = tail.split("/")
            fields["type"]        = tail_parts[0] if tail_parts else ""
            fields["tags"]        = tail_parts[1] if len(tail_parts) > 1 else ""
    except Exception as e:
        warn(f"Fingerprint parse error: {e}")
    return fields

def discover_versions() -> list[str]:
    """Fetch developer.android.com/about/versions and return sorted version list."""
    log("Fetching Android versions page...")
    html = http_get(f"{GOOGLE_URL}/about/versions")
    if not html:
        die(f"Failed to fetch {GOOGLE_URL}/about/versions")

    versions = sorted(
        set(re.findall(r'developer\.android\.com/about/versions/(\d+)', html)),
        key=int,
        reverse=True,
    )
    if not versions:
        die("No Android versions found on the page.")
    log(f"Discovered versions: {' '.join(versions)}")
    return versions


def discover_ota_pages(version: str) -> list[tuple[int, str]]:
    """
    For a given version, return list of (qpr_num, path) tuples,
    sorted by QPR number descending. qpr_num=0 means base OTA page.
    """
    version_page = f"{GOOGLE_URL}/about/versions/{version}"
    log(f"Checking version page: {version_page}")

    html = http_get(version_page)
    if not html:
        warn(f"Empty response for version {version}, skipping.")
        return []

    results: list[tuple[int, str]] = []

    for m in re.finditer(
        rf'href="(/about/versions/{version}/qpr(\d+)/download-ota)"', html
    ):
        path, qpr_str = m.group(1), m.group(2)
        results.append((int(qpr_str), path))

    base_path = f"/about/versions/{version}/download-ota"
    if f'"{base_path}"' in html:
        results.append((0, base_path))

    results.sort(key=lambda x: x[0], reverse=True)
    return results


def collect_device_candidates(
    ota_page_url: str,
    target_codename: Optional[str],
    target_model: Optional[str],
) -> list[dict]:
    """
    Fetch an OTA page and return list of matching device dicts.
    Each dict: {model, product, codename, ota_url}
    """
    html = http_get(ota_page_url)
    if not html:
        warn(f"Empty OTA page: {ota_page_url}")
        return []

    ota_urls = sorted(set(re.findall(
        r'https://dl\.google\.com/[^\s"]+_beta[^\s"]*?\.zip', html
    )))

    if not ota_urls:
        log("No beta OTA URLs found on this page.")
        return []

    log(f"Found {len(ota_urls)} beta OTA URL(s).")
    candidates = []

    for url in ota_urls:
        filename = url.split("/")[-1]
        m = re.match(r'^([a-z0-9_]+_beta)', filename)
        if not m:
            continue
        product  = m.group(1)
        codename = product.removesuffix("_beta")
        model    = CODENAME_MAP.get(codename)

        if not model:
            warn(f"Unknown codename '{codename}', skipping.")
            continue

        if target_codename and codename != target_codename:
            continue
        if target_model and model != target_model:
            continue

        log(f"Candidate: {model} ({codename})")
        candidates.append({
            "model":    model,
            "product":  product,
            "codename": codename,
            "ota_url":  url,
        })

    return candidates


def fetch_pif_props(device: dict) -> dict:
    """
    Download the first 8 KB of the OTA zip, parse metadata,
    and return a complete PIF props dict.
    """
    log(f"Fetching OTA header for {device['model']} ({device['codename']})...")
    raw = http_get_bytes(device["ota_url"])
    if not raw:
        die(f"Failed to fetch OTA header bytes from: {device['ota_url']}")

    meta = parse_ota_metadata(raw)
    if "fingerprint" not in meta:
        die("Could not extract fingerprint from OTA header.")
    if "security_patch" not in meta:
        die("Could not extract security patch level from OTA header.")

    fp = meta["fingerprint"]
    sp = meta["security_patch"]
    log(f"Fingerprint:    {fp}")
    log(f"Security Patch: {sp}")

    fp_fields = parse_fingerprint(fp)
    codename  = device["codename"]

    return {
        "TYPE":                    fp_fields.get("type", "user"),
        "TAGS":                    fp_fields.get("tags", "release-keys"),
        "ID":                      fp_fields.get("id", ""),
        "BRAND":                   fp_fields.get("brand", "google"),
        "DEVICE":                  fp_fields.get("device", codename),
        "FINGERPRINT":             fp,
        "MANUFACTURER":            "Google",
        "MODEL":                   device["model"],
        "PRODUCT":                 fp_fields.get("product", device["product"]),
        "RELEASE":                 fp_fields.get("release", ""),
        "SECURITY_PATCH":          sp,
        "DEVICE_INITIAL_SDK_INT":  SDK_MAP.get(codename, "21"),
        "DEBUG":                   False,
        "SDK_INT":                 fp_fields.get("release", ""),
    }

def main() -> None:
    global VERBOSE

    parser = argparse.ArgumentParser(
        description="Fetch Google Pixel Beta OTA metadata → gms_certified_props.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("output", nargs="?", default=DEFAULT_OUT,
                        help=f"Output JSON file (default: {DEFAULT_OUT})")
    parser.add_argument("-d", "--device",  metavar="CODENAME",
                        help="Target device codename (e.g. blazer)")
    parser.add_argument("-m", "--model",   metavar="MODEL",
                        help='Target model name (e.g. "Pixel 10 Pro")')
    parser.add_argument("-r", "--random",  action="store_true",
                        help="Pick a random device instead of first match")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose HTTP output")
    args = parser.parse_args()

    VERBOSE = args.verbose

    versions = discover_versions()

    for version in versions:
        ota_pages = discover_ota_pages(version)
        if not ota_pages:
            log(f"No OTA pages found for Android {version}.")
            continue

        for qpr_num, qpr_path in ota_pages:
            ota_page_url = f"{GOOGLE_URL}{qpr_path}"
            label = f"Android {version}" + (f" QPR{qpr_num}" if qpr_num else "")
            log(f"Trying OTA page: {ota_page_url} ({label})")

            candidates = collect_device_candidates(
                ota_page_url, args.device, args.model
            )
            if not candidates:
                continue

            device = random.choice(candidates) if args.random else candidates[0]
            log(f"Selected: {device['model']} ({device['product']}) — {label}")
            log(f"OTA URL:  {device['ota_url']}")

            props = fetch_pif_props(device)

            output_str = json.dumps(props, indent=4)
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(output_str + "\n")

            log(f"Written: {args.output}")
            print()
            print(output_str)
            sys.exit(0)

    die("No valid beta OTA found across all versions/QPR pages.")


if __name__ == "__main__":
    main()

