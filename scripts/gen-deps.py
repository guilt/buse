#!/usr/bin/env python3
"""Generate docs/DEPENDENCIES.md from Cargo metadata and the resolved lockfile.

The generated document is checked by `make docs-check`, so adding/changing a
crate in Cargo.toml or Cargo.lock forces the dependency documentation to be
regenerated and reviewed. Every direct dependency also needs a human-readable
purpose in the maps below; unknown crates fail generation with a clear error.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "DEPENDENCIES.md"

# Purpose for every direct dependency alias in the root Cargo.toml.
PURPOSES = {
    "aes": "AES block cipher for XTS/CTR sector encryption and AEAD/volume unlock",
    "aes-gcm": "AES-256-GCM authenticated encryption (`aead@`/`enc@`, vault and volume helpers)",
    "argon2": "Argon2id passphrase derivation for VeraCrypt and Atlas volume unlocks",
    "aria": "ARIA block cipher for XTS/stream sector encryption",
    "atlas-bitlocker": "BitLocker unlock, Elephant diffuser and external-key support (buse fork)",
    "atlas-corestorage": "Apple CoreStorage / FileVault 2 header and key unlocking",
    "atlas-fs-core": "Shared filesystem and volume parsing helpers used by the Atlas crates",
    "atlas-luks": "LUKS1/LUKS2 unlock and writable integrity-aware volumes (buse fork)",
    "belt-block": "BelT block cipher for XTS/stream sector encryption",
    "blake2": "BLAKE2 hash for VeraCrypt key derivation",
    "camellia": "Camellia block cipher for XTS/stream sector encryption",
    "cast6": "CAST-256 block cipher for XTS/stream sector encryption",
    "chacha20": "ChaCha20 stream cipher for sector encryption",
    "chacha20poly1305": "ChaCha20-Poly1305 authenticated encryption (`aead@`/`enc@` and vault)",
    "cipher": "RustCrypto block-cipher traits shared by the cipher builders",
    "getrandom": "OS randomness for AEAD nonces and Shamir/`split@`/`shares@` coefficients",
    "gift-cipher": "GIFT block cipher for XTS/stream sector encryption",
    "hkdf": "HKDF-SHA256 derivation for hybrid X25519+ML-KEM-768 vault key slots",
    "iscsi-target": "Pure-Rust iSCSI target for `buse iscsi` and Windows attach (buse fork)",
    "kuznyechik": "Kuznyechik block cipher for XTS/stream sector encryption",
    "log": "Logging facade used by the iSCSI target",
    "ml-dsa": "ML-DSA-65 (FIPS 204) signatures for `vault@` headers",
    "ml-kem": "ML-KEM-768 (FIPS 203) post-quantum vault key slots",
    "pbkdf2": "PBKDF2-HMAC key derivation for VeraCrypt/LUKS unlockers and key wrapping",
    "rc6": "RC6 block cipher for XTS/stream sector encryption",
    "rustls": "TLS 1.2/1.3 transport for NBD STARTTLS/mTLS (`tls` feature)",
    "rustls-native-certs": "System trust-root loading for rustls NBD clients",
    "rustls-pemfile": "PEM certificate/key parsing for rustls NBD TLS",
    "serpent": "Serpent block cipher for XTS/stream sector encryption",
    "sha2": "SHA-256/SHA-512 hashing for key derivation, AEAD/PBKDF2 and vault signing",
    "sm4": "SM4 block cipher for XTS/stream sector encryption",
    "streebog": "Streebog hash for VeraCrypt key derivation",
    "twofish": "Twofish block cipher for XTS/stream sector encryption",
    "whirlpool": "Whirlpool hash for VeraCrypt key derivation",
    "x25519-dalek": "X25519 key agreement for hybrid X25519+ML-KEM-768 vault slots",
    "xts-mode": "XTS mode construction for sector encryption",
    "zeroize": "Best-effort wiping of key material and cipher state",
}

VENDOR_INFO = {
    "buse-atlas-luks": "buse fork of `atlas-luks` 26.1.1-a: LUKS1/LUKS2 unlock and writable integrity-aware volumes",
    "buse-atlas-bitlocker": "buse fork of `atlas-bitlocker` 26.1.1-a: BitLocker unlock/diffuser and writable external-key support",
    "buse-iscsi-target": "buse fork of `iscsi-target` 1.0.0: pure-Rust iSCSI target with Windows-initiator compatibility fixes",
}

# Extra purposes for direct dependencies of the vendored fork crates.
VENDOR_DEP_PURPOSES = {
    "buse-atlas-luks": "LUKS1/LUKS2 unlock and writable integrity-aware volumes (buse fork)",
    "base64": "Base64 encoding/decoding of Atlas volume metadata and keys",
    "hmac": "HMAC authentication for LUKS/Atlas integrity metadata",
    "serde_json": "JSON parsing for Atlas volume metadata",
    "sha1": "SHA-1 hashing for legacy LUKS and Atlas volume metadata",
    "byteorder": "Endianness helpers for iSCSI/SCSI framing",
    "crc32c": "CRC32C checksums for iSCSI header/data digests",
    "hex": "Hex encoding/decoding for CHAP and diagnostics",
    "md5": "MD5 hashing for CHAP authentication",
    "rand": "Randomness for CHAP challenges and iSCSI state",
    "thiserror": "Error derive support for the vendored iSCSI target",
    "zstd": "Compression for the vendored `atlas-luks` test-util fixtures (not enabled by buse)",
}

# Vendor-manifest dependencies that are not activated in the root build (and
# therefore absent from cargo metadata's resolved package set).
VENDOR_UNRESOLVED_LICENSES = {
    "zstd": "MIT OR Apache-2.0",
}


def fail(message):
    print(f"gen-deps: error: {message}", file=sys.stderr)
    sys.exit(1)


def metadata():
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--all-features"],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        fail("`cargo metadata --locked --all-features` failed")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        fail(f"cannot parse cargo metadata: {exc}")


def md_cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def build_document():
    data = metadata()
    packages = {pkg["id"]: pkg for pkg in data["packages"]}
    root = next((p for p in data["packages"] if p["name"] == "buse-rs"), None)
    if root is None:
        fail("buse-rs root package not found in cargo metadata")
    nodes = {node["id"]: node for node in data["resolve"]["nodes"]}
    root_node = nodes[root["id"]]

    features = root["features"]
    if any(entry.startswith("dep:") for entry in features.get("default", [])):
        fail("default feature set must stay dependency-free")
    root_deps = [dep for dep in root["dependencies"] if dep.get("kind") is None]
    non_optional = [dep["name"] for dep in root_deps if not dep.get("optional")]
    if non_optional:
        fail(f"core dependencies must stay optional: {', '.join(non_optional)}")

    by_alias = {}
    for dep in root_deps:
        alias = dep.get("rename") or dep["name"]
        by_alias[alias] = dep

    def resolved_root_package(actual_name):
        matches = [
            packages[edge["pkg"]]
            for edge in root_node["deps"]
            if any(kind.get("kind") is None for kind in edge["dep_kinds"])
            and packages[edge["pkg"]]["name"] == actual_name
        ]
        if len(matches) != 1:
            fail(
                f"cannot uniquely resolve direct dependency `{actual_name}` "
                f"(found {len(matches)} resolved packages)"
            )
        return matches[0]

    lines = [
        "# Dependencies and licenses",
        "",
        "<!-- Generated by scripts/gen-deps.py; do not edit by hand. -->",
        "",
        "This document is generated from `Cargo.toml`, `Cargo.lock` and cargo",
        "metadata with all features enabled. Run `make docs` after changing a",
        "dependency; `make docs-check` (run in CI) fails when this file is stale.",
        "",
        "## Core and optional features",
        "",
        "The default `buse-rs` core has **zero Rust crate dependencies**. All",
        "third-party crates below are optional, additive features: `crypto`,",
        "`iscsi` and `tls`.",
        "",
        "## Direct dependencies by feature",
        "",
    ]

    covered = set()
    for feature in sorted(name for name in features if name != "default"):
        entries = [entry for entry in features[feature] if entry.startswith("dep:")]
        if not entries:
            continue
        lines.extend(
            [
                f"### `{feature}`",
                "",
                "| Dependency | Requirement | Resolved | License | Purpose |",
                "|---|---|---|---|---|",
            ]
        )
        for entry in sorted(entries):
            alias = entry[len("dep:") :]
            dep = by_alias.get(alias)
            if dep is None:
                fail(f"feature `{feature}` references unknown dependency `{alias}`")
            covered.add(alias)
            pkg = resolved_root_package(dep["name"])
            purpose = PURPOSES.get(alias)
            if not purpose:
                fail(
                    f"direct dependency `{alias}` has no purpose in scripts/gen-deps.py; "
                    "add one so it is called out in docs/DEPENDENCIES.md"
                )
            license_name = pkg.get("license")
            if not license_name:
                fail(f"resolved package `{pkg['name']}` has no license metadata")
            label = f"`{alias}`"
            if alias != dep["name"]:
                label += f" (`{dep['name']}`)"
            lines.append(
                f"| {label} | `{dep['req']}` | `{pkg['version']}` | {md_cell(license_name)} | {md_cell(purpose)} |"
            )
        lines.append("")

    uncalled = sorted(set(by_alias) - covered)
    if uncalled:
        fail(
            "direct dependencies are not attached to any feature: "
            + ", ".join(uncalled)
        )

    vendor_dir = os.path.join(str(ROOT), "vendor") + os.sep
    vendor_packages = sorted(
        (
            pkg
            for pkg in data["packages"]
            if pkg.get("manifest_path", "").startswith(vendor_dir)
        ),
        key=lambda pkg: pkg["name"],
    )
    lines.extend(
        [
            "## Vendored fork crates",
            "",
            "These crates live under `vendor/` and are published under `buse-*`",
            "names for crates.io; the vendored copies remain the source of truth.",
            "",
            "| Crate | Version | License | Purpose |",
            "|---|---|---|---|",
        ]
    )
    for pkg in vendor_packages:
        purpose = VENDOR_INFO.get(pkg["name"])
        if not purpose:
            fail(
                f"vendored crate `{pkg['name']}` has no description in scripts/gen-deps.py"
            )
        license_name = pkg.get("license")
        if not license_name:
            fail(f"vendored crate `{pkg['name']}` has no license metadata")
        lines.append(
            f"| `{pkg['name']}` | `{pkg['version']}` | {md_cell(license_name)} | {md_cell(purpose)} |"
        )
    lines.append("")

    lines.extend(
        [
            "### Vendored crate direct dependencies",
            "",
            "| Client | Dependency | Requirement | Resolved | License | Purpose |",
            "|---|---|---|---|---|---|",
        ]
    )
    unresolved_notes = []
    for vendor_pkg in vendor_packages:
        vendor_node = nodes[vendor_pkg["id"]]
        dep_specs = {
            dep["name"]: dep
            for dep in vendor_pkg.get("dependencies", [])
            if dep.get("kind") is None
        }
        resolved_names = set()
        for edge in vendor_node["deps"]:
            if not any(kind.get("kind") is None for kind in edge["dep_kinds"]):
                continue
            pkg = packages[edge["pkg"]]
            resolved_names.add(pkg["name"])
            spec = dep_specs.get(pkg["name"])
            req = spec["req"] if spec else "*"
            purpose = VENDOR_DEP_PURPOSES.get(pkg["name"]) or PURPOSES.get(pkg["name"])
            if not purpose:
                fail(
                    f"vendored dependency `{pkg['name']}` (used by {vendor_pkg['name']}) "
                    "has no purpose in scripts/gen-deps.py"
                )
            license_name = pkg.get("license")
            if not license_name:
                fail(f"resolved package `{pkg['name']}` has no license metadata")
            lines.append(
                f"| `{vendor_pkg['name']}` | `{pkg['name']}` | `{req}` | `{pkg['version']}` | {md_cell(license_name)} | {md_cell(purpose)} |"
            )
        for name in sorted(set(dep_specs) - resolved_names):
            spec = dep_specs[name]
            license_name = VENDOR_UNRESOLVED_LICENSES.get(name)
            if not license_name:
                fail(
                    f"unresolved vendor dependency `{name}` (in {vendor_pkg['name']}) "
                    "needs a license entry in scripts/gen-deps.py"
                )
            unresolved_notes.append(
                f"- `{vendor_pkg['name']}` → `{name}` (`{spec['req']}`, "
                f"{license_name}): not enabled by the root crate."
            )
    lines.append("")
    if unresolved_notes:
        lines.extend(
            [
                "Vendor-manifest dependencies not in the resolved root graph:",
                "",
                *unresolved_notes,
                "",
            ]
        )

    inventory = sorted(
        (pkg for pkg in data["packages"] if pkg["id"] != root["id"]),
        key=lambda pkg: (pkg["name"], pkg["version"]),
    )
    lines.extend(
        [
            "## Resolved dependency inventory",
            "",
            f"All {len(inventory)} packages in the resolved dependency graph with",
            "all root features enabled (`Cargo.lock` + cargo metadata):",
            "",
            "| Crate | Version | License | Source |",
            "|---|---|---|---|",
        ]
    )
    for pkg in inventory:
        license_name = pkg.get("license")
        if not license_name:
            fail(f"resolved package `{pkg['name']}` has no license metadata")
        manifest = pkg.get("manifest_path", "")
        if manifest.startswith(vendor_dir):
            source = "vendored (`vendor/`)"
        elif (pkg.get("source") or "").startswith("registry+"):
            source = "crates.io"
        elif pkg.get("source"):
            source = pkg["source"]
        else:
            source = "local path"
        lines.append(
            f"| `{pkg['name']}` | `{pkg['version']}` | {md_cell(license_name)} | {source} |"
        )
    lines.extend(
        [
            "",
            "## License notes",
            "",
            "- The `buse` crate itself is MIT licensed (see `LICENSE.md`).",
            "- Every third-party crate remains under its own license shown above;",
            "  all are permissive (MIT, Apache-2.0, BSD, ISC, Unlicense, or",
            "  combinations).",
            "- The `crypto`, `iscsi` and `tls` features are optional; the default",
            "  build has no Rust crate dependency graph to audit.",
            "",
        ]
    )
    return "\n".join(lines)


def main():
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help")):
        print("usage: scripts/gen-deps.py [OUTPUT_PATH]")
        return
    content = build_document()
    if len(sys.argv) > 1:
        target.write_text(content)
    else:
        target.write_text(content)
    if target == OUT:
        print(f"generated {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
