#!/usr/bin/env python3
"""Extract the applicability facts behind privr's Windows policy controls.

Maintenance tooling only. Nothing here ships in the binary, and `cargo test`
reads the checked-in result offline.

  windows_policies.py --write   Refresh windows-policies.json for review.
  windows_policies.py --check   Report vendor changes and dead citations.

Both modes read Microsoft's policy definition files (DDF) and its reference
pages. A difference is a prompt for a person to review, never a verdict: these
sources say where Microsoft offers a policy, not what an edition obeys.
"""

import argparse
import concurrent.futures
import hashlib
import io
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
OUTPUT = HERE / "windows-policies.json"
SOURCES = HERE.parent.parent / "src"
# Lists every published archive, newest first.
DDF_INDEX = "https://learn.microsoft.com/en-us/windows/client-management/mdm/configuration-service-provider-ddf"
CSP = "https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-"
# GetProductInfo product types for Home N, Home China, Home Single Language
# and Home.
HOME = {0x62, 0x63, 0x64, 0x65}
PRO = 0x30

# control, reference page, policy, definition file, registry value when the
# page does not print it (list-valued and enumerated policies do not).
POLICIES = [
    ("windows.advertising.id", "privacy", "DisableAdvertisingId", "Privacy", None),
    ("windows.ai.copilot-shell", "windowsai", "TurnOffWindowsCopilot", "WindowsAI", None),
    ("windows.ai.recall-snapshot", "windowsai", "DisableAIDataAnalysis", "WindowsAI", None),
    ("windows.capability.account-info", "privacy", "LetAppsAccessAccountInfo", "Privacy", "LetAppsAccessAccountInfo"),
    ("windows.capability.activity", "privacy", "LetAppsAccessMotion", "Privacy", "LetAppsAccessMotion"),
    ("windows.clipboard.history", "experience", "AllowClipboardHistory", "Experience", None),
    ("windows.delivery-optimization.mode", "deliveryoptimization", "DODownloadMode", "DeliveryOptimization", "DODownloadMode"),
    ("windows.diagnostics.error-reporting", "errorreporting", "DisableWindowsErrorReporting", "ErrorReporting", None),
    ("windows.diagnostics.inventory-collector", "admx-appcompat", "AppCompatTurnOffProgramInventory", "ADMX_AppCompat", None),
    ("windows.diagnostics.level", "system", "AllowTelemetry", "System", "AllowTelemetry"),
    ("windows.security.llmnr", "admx-dnsclient", "Turn_Off_Multicast", "ADMX_DnsClient", None),
    ("windows.security.ncsi-probing", "connectivity", "DisallowNetworkConnectivityActiveTests", "Connectivity", None),
    ("windows.storage.thumbnail-cache", "admx-windowsexplorer", "NoCacheThumbNailPictures", "ADMX_WindowsExplorer", None),
    ("windows.storage.dma-protection", "dmaguard", "DeviceEnumerationPolicy", "DmaGuard", "DeviceEnumerationPolicy"),
]


def fetch(url, accept="*/*", attempts=3):
    request = urllib.request.Request(
        url, headers={"Accept": accept, "User-Agent": "Mozilla/5.0 (policy review)"}
    )
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            # A definite answer. Anything else may be a passing failure.
            if error.code in (404, 410) or attempt + 1 == attempts:
                raise
        except OSError:
            if attempt + 1 == attempts:
                raise
        time.sleep(2 * (attempt + 1))


def tag(node):
    return node.tag.rsplit("}", 1)[-1]


def definition(archive, area, policy):
    """The editions and build floors one policy node declares."""
    name = next(n for n in archive.namelist() if n.endswith(f"/{area}_AreaDDF.xml"))
    found = []
    for node in ET.fromstring(archive.read(name)).iter():
        if tag(node) != "Node":
            continue
        if not any(tag(c) == "NodeName" and c.text == policy for c in node):
            continue
        facts = {
            tag(c): (c.text or "").strip()
            for properties in node
            if tag(properties) == "DFProperties"
            for c in properties.iter()
        }
        found.append((facts["EditionAllowList"], facts["OsBuildVersion"]))
    if len(set(found)) != 1:
        raise SystemExit(f"{policy}: expected one definition, found {sorted(set(found))}")
    editions = {int(code, 16) for code in found[0][0].split(";") if code.strip()}
    # 99.9.99999 marks a preview entry, not a release.
    builds = [b.strip() for b in found[0][1].split(",") if not b.strip().startswith("99.")]
    return editions, builds


def cell(section, row):
    match = re.search(rf"^\| {re.escape(row)} \| (.*?) \|$", section, re.M)
    return match[1] if match else None


def reference(pages, page, policy):
    text = pages[page].replace("\\_", "_")
    match = re.search(rf"^## {re.escape(policy)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if match is None:
        raise SystemExit(f"{policy}: no section on the {page} page")
    section = match[1]
    editions = next(
        line.split("|")[2]
        for line in section.splitlines()
        if line.startswith("| ✅") or line.startswith("| ❌")
    )
    return (
        sorted(re.findall(r"✅ ([^✅❌]+?)(?=\s*(?:✅|❌|$))", editions.strip())),
        cell(section, "Registry Key Name"),
        cell(section, "Registry Value Name"),
    )


def newest_definitions():
    index = fetch(DDF_INDEX, "text/markdown").decode()
    links = re.findall(r"https://download\.microsoft\.com/[^)\s]+/DDFv2\w+\.zip", index)
    if not links:
        raise SystemExit("No definition archive is listed on Microsoft's index page")
    return links[0]


def extract():
    source = newest_definitions()
    pages = sorted({page for _, page, *_ in POLICIES})
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        archive_job = pool.submit(fetch, source)
        texts = pool.map(lambda p: fetch(CSP + p, "text/markdown").decode().replace("\r\n", "\n"), pages)
        pages = dict(zip(pages, texts))
        data = archive_job.result()
    archive = zipfile.ZipFile(io.BytesIO(data))
    rows = []
    for control, page, policy, area, known_value in POLICIES:
        editions, builds = definition(archive, area, policy)
        listed, key, value = reference(pages, page, policy)
        rows.append(
            {
                "control": control,
                "policy": policy,
                "page": CSP + page,
                "registry_key": key,
                "registry_value": value or known_value,
                "definition_lists_home": bool(editions & HOME),
                "definition_lists_pro": PRO in editions,
                "definition_builds": builds,
                "reference_editions": listed,
            }
        )
    return {
        "schema": 1,
        "definition_files": source,
        "definition_sha256": hashlib.sha256(data).hexdigest(),
        "policies": rows,
    }


def dead_citations():
    urls = set()
    for path in SOURCES.rglob("*.rs"):
        # Only links in the catalogue and its explanations are claims.
        if "catalog" in path.parts or path.name == "explain.rs":
            urls.update(re.findall(r'"(https://[^"\s{}]+)"', path.read_text()))

    def probe(url):
        try:
            fetch(url)
        except urllib.error.HTTPError as error:
            return url, f"HTTP {error.code}", error.code in (404, 410)
        except OSError as error:
            return url, str(error), False
        return None

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return len(urls), [r for r in pool.map(probe, sorted(urls)) if r]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    arguments = parser.parse_args()

    current = extract()
    if arguments.write:
        OUTPUT.write_text(json.dumps(current, indent=2, ensure_ascii=False) + "\n")
        print(f"Wrote {len(current['policies'])} policies. Review the diff.")
        return 0

    recorded = json.loads(OUTPUT.read_text())
    changed = False
    before = {row["control"]: row for row in recorded["policies"]}
    for row in current["policies"]:
        old = before.pop(row["control"], {})
        for field, value in row.items():
            if old.get(field) != value:
                changed = True
                print(f"CHANGED {row['control']} {field}: {old.get(field)!r} -> {value!r}")
    for control in before:
        changed = True
        print(f"CHANGED {control}: no longer extracted")
    if recorded["definition_files"] != current["definition_files"]:
        changed = True
        print(f"CHANGED the newest definition archive: {current['definition_files']}")
    if recorded["definition_sha256"] != current["definition_sha256"]:
        changed = True
        print("CHANGED the definition archive's SHA-256")

    total, problems = dead_citations()
    for url, reason, dead in problems:
        print(f"{'DEAD' if dead else 'UNREACHABLE'} {url}: {reason}")
    print(
        f"Checked {len(current['policies'])} policies and {total} citations: "
        f"{'review needed' if changed or problems else 'no change'}."
    )
    # A citation that could not be read was not checked, so it is not a pass.
    return 1 if changed or problems else 0


if __name__ == "__main__":
    sys.exit(main())
