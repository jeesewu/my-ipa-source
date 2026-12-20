#!/usr/bin/env python3
"""
Aggregate GitHub Release IPAs into an AltStore / SideStore / LiveContainer Source JSON.

Zero third-party dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import struct
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "repos.json"
CACHE_PATH = ROOT / "cache.json"
OUTPUT_PATH = ROOT / "apps.json"
ICONS_DIR = ROOT / "icons"

GITHUB_API = "https://api.github.com"
USER_AGENT = "Personal-IPA-Source-Generator/1.0"
EXCLUDED_ENTITLEMENTS = {
    "application-identifier",
    "com.apple.developer.team-identifier",
}

# Mach-O magic constants
MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171


def log(msg: str) -> None:
    print(msg, flush=True)


def github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def http_get_json(url: str) -> Any:
    req = urllib.request.Request(url, headers=github_headers())
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def download_file(url: str, dest: Path) -> None:
    headers = {"User-Agent": USER_AGENT}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and "github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=180) as resp, dest.open("wb") as f:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            f.write(chunk)


def find_target_release(repo: str, asset_regex: str, include_prerelease: bool) -> tuple[dict[str, Any], dict[str, Any]] | None:
    pattern = re.compile(asset_regex, re.IGNORECASE)

    if not include_prerelease:
        try:
            rel = http_get_json(f"{GITHUB_API}/repos/{repo}/releases/latest")
            candidates = [rel]
        except urllib.error.HTTPError as e:
            if e.code == 404:
                candidates = http_get_json(f"{GITHUB_API}/repos/{repo}/releases?per_page=10")
            else:
                raise
    else:
        candidates = http_get_json(f"{GITHUB_API}/repos/{repo}/releases?per_page=15")

    for rel in candidates:
        if rel.get("draft"):
            continue
        if not include_prerelease and rel.get("prerelease"):
            continue
        for asset in rel.get("assets", []):
            name = asset.get("name", "")
            if pattern.search(name):
                return rel, asset
    return None


def uncrush_cgbi_png(data: bytes) -> bytes:
    """Convert Apple's CgBI-crushed PNG (common inside IPAs) into a standard PNG."""
    png_sig = b"\x89PNG\r\n\x1a\n"
    if not data.startswith(png_sig):
        return data

    pos = 8
    chunks: list[tuple[bytes, bytes]] = []
    has_cgbi = False
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"CgBI":
            has_cgbi = True
            continue
        chunks.append((ctype, cdata))

    if not has_cgbi:
        return data

    ihdr = next((d for t, d in chunks if t == b"IHDR"), None)
    if not ihdr or len(ihdr) < 13:
        return data

    width, height, bit_depth, color_type = struct.unpack(">IIBB", ihdr[:10])
    idat_raw = b"".join(d for t, d in chunks if t == b"IDAT")
    try:
        raw = zlib.decompress(idat_raw, -zlib.MAX_WBITS)
    except zlib.error:
        return data

    # Swap B and R channels for 8-bit RGB (type 2) or RGBA (type 6)
    if bit_depth == 8 and color_type in (2, 6):
        bpp = 3 if color_type == 2 else 4
        stride = width * bpp
        out = bytearray()
        idx = 0
        for _ in range(height):
            if idx + 1 + stride > len(raw):
                return data
            out.append(raw[idx])  # filter byte
            row = bytearray(raw[idx + 1 : idx + 1 + stride])
            for p in range(0, stride, bpp):
                row[p], row[p + 2] = row[p + 2], row[p]
            out.extend(row)
            idx += 1 + stride
        compressed = zlib.compress(bytes(out))
    else:
        compressed = zlib.compress(raw)

    def make_chunk(ctype: bytes, cdata: bytes) -> bytes:
        crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        return struct.pack(">I", len(cdata)) + ctype + cdata + struct.pack(">I", crc)

    rebuilt = bytearray(png_sig)
    wrote_idat = False
    for ctype, cdata in chunks:
        if ctype == b"IDAT":
            if not wrote_idat:
                rebuilt.extend(make_chunk(b"IDAT", compressed))
                wrote_idat = True
            continue
        rebuilt.extend(make_chunk(ctype, cdata))
    return bytes(rebuilt)


def _extract_entitlements_from_slice(blob: bytes) -> list[str]:
    """Parse LC_CODE_SIGNATURE from a single thin Mach-O slice and return entitlement keys."""
    if len(blob) < 28:
        return []
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic == MH_MAGIC_64:
        endian, header_size = "<", 32
    elif magic == MH_CIGAM_64:
        endian, header_size = ">", 32
    elif magic == MH_MAGIC:
        endian, header_size = "<", 28
    elif magic == MH_CIGAM:
        endian, header_size = ">", 28
    else:
        return []

    ncmds = struct.unpack_from(f"{endian}I", blob, 16)[0]
    offset = header_size
    sig_offset = None
    sig_size = None
    for _ in range(ncmds):
        if offset + 8 > len(blob):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", blob, offset)
        if cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            sig_offset, sig_size = struct.unpack_from(f"{endian}II", blob, offset + 8)
            break
        if cmdsize < 8:
            break
        offset += cmdsize

    if sig_offset is None or sig_size is None or sig_offset + 12 > len(blob):
        return []

    super_magic, super_len, blob_count = struct.unpack_from(">III", blob, sig_offset)
    if super_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        return []

    for i in range(blob_count):
        idx_pos = sig_offset + 12 + i * 8
        if idx_pos + 8 > len(blob):
            break
        _, entry_rel = struct.unpack_from(">II", blob, idx_pos)
        ent_pos = sig_offset + entry_rel
        if ent_pos + 8 > len(blob):
            continue
        emagic, elength = struct.unpack_from(">II", blob, ent_pos)
        if emagic == CSMAGIC_EMBEDDED_ENTITLEMENTS and ent_pos + elength <= len(blob):
            xml_bytes = blob[ent_pos + 8 : ent_pos + elength]
            try:
                parsed = plistlib.loads(xml_bytes)
                if isinstance(parsed, dict):
                    return [str(k) for k in parsed.keys() if k not in EXCLUDED_ENTITLEMENTS]
            except Exception:
                return []
    return []


def extract_entitlements_from_macho(blob: bytes) -> list[str]:
    """Return sorted entitlement keys from a thin or fat Mach-O executable."""
    if len(blob) < 8:
        return []
    magic_be = struct.unpack_from(">I", blob, 0)[0]
    if magic_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", blob, 4)[0]
        if 8 + nfat * 20 <= len(blob):
            for i in range(nfat):
                _, _, offset, size, _ = struct.unpack_from(">IIIII", blob, 8 + i * 20)
                if offset + size <= len(blob):
                    keys = _extract_entitlements_from_slice(blob[offset : offset + size])
                    if keys:
                        return keys
        return []
    if magic_be == FAT_MAGIC_64:
        nfat = struct.unpack_from(">I", blob, 4)[0]
        if 8 + nfat * 32 <= len(blob):
            for i in range(nfat):
                _, _, offset, size, _, _ = struct.unpack_from(">IIQQII", blob, 8 + i * 32)
                if offset + size <= len(blob):
                    keys = _extract_entitlements_from_slice(blob[offset : offset + size])
                    if keys:
                        return keys
        return []
    return _extract_entitlements_from_slice(blob)


def pick_icon_bytes(zf: zipfile.ZipFile, app_dir: str, info: dict[str, Any]) -> bytes | None:
    """Find the largest app icon PNG inside Payload/<App>.app and uncrush CgBI if needed."""
    candidates: list[str] = []
    for icons_key in ("CFBundleIcons", "CFBundleIcons~ipad"):
        icons_dict = info.get(icons_key)
        if isinstance(icons_dict, dict):
            primary = icons_dict.get("CFBundlePrimaryIcon")
            if isinstance(primary, dict):
                files = primary.get("CFBundleIconFiles")
                if isinstance(files, list):
                    candidates.extend(str(f) for f in files)
    if isinstance(info.get("CFBundleIconFiles"), list):
        candidates.extend(str(f) for f in info["CFBundleIconFiles"])
    if isinstance(info.get("CFBundleIconFile"), str):
        candidates.append(info["CFBundleIconFile"])

    names_in_app = [
        n for n in zf.namelist()
        if n.startswith(app_dir) and "/" not in n[len(app_dir) :] and n.lower().endswith(".png")
    ]

    best_info: zipfile.ZipInfo | None = None
    prefixes = list(dict.fromkeys(candidates))  # deduplicate keeping order
    for prefix in prefixes:
        matches = [
            n for n in names_in_app
            if Path(n).name == prefix or Path(n).name.startswith(prefix)
        ]
        for m in matches:
            zi = zf.getinfo(m)
            if best_info is None or zi.file_size > best_info.file_size:
                best_info = zi

    if best_info is None:
        fallback = [n for n in names_in_app if "appicon" in Path(n).name.lower()]
        for m in fallback:
            zi = zf.getinfo(m)
            if best_info is None or zi.file_size > best_info.file_size:
                best_info = zi

    if best_info is None:
        return None
    return uncrush_cgbi_png(zf.read(best_info.filename))


def inspect_ipa(ipa_path: Path) -> dict[str, Any]:
    """Read Info.plist, permissions, entitlements, and icon from an IPA file."""
    with zipfile.ZipFile(ipa_path, "r") as zf:
        app_plists = [
            n for n in zf.namelist()
            if re.match(r"^Payload/[^/]+\.app/Info\.plist$", n)
        ]
        if not app_plists:
            raise ValueError("IPA 中未找到 Payload/*.app/Info.plist")

        plist_name = app_plists[0]
        app_dir = plist_name[: -len("Info.plist")]
        info = plistlib.loads(zf.read(plist_name))

        bundle_id = info.get("CFBundleIdentifier")
        if not bundle_id:
            raise ValueError("Info.plist 缺少 CFBundleIdentifier")

        version = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "0.0.0")
        build_version = str(info.get("CFBundleVersion") or version)
        display_name = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or bundle_id)
        min_os = str(info.get("MinimumOSVersion") or "")

        # Collect privacy usage descriptions from main app and extensions
        privacy: dict[str, str] = {}
        for k, v in info.items():
            if isinstance(k, str) and k.endswith("UsageDescription") and isinstance(v, str):
                privacy[k] = v

        # Collect entitlements from main executable and PlugIns/*.appex executables
        entitlements: set[str] = set()
        main_exec = info.get("CFBundleExecutable")
        if isinstance(main_exec, str):
            exec_path = app_dir + main_exec
            if exec_path in zf.namelist():
                entitlements.update(extract_entitlements_from_macho(zf.read(exec_path)))

        for n in zf.namelist():
            if re.match(rf"^{re.escape(app_dir)}PlugIns/[^/]+\.appex/Info\.plist$", n):
                ext_dir = n[: -len("Info.plist")]
                try:
                    ext_info = plistlib.loads(zf.read(n))
                except Exception:
                    continue
                for k, v in ext_info.items():
                    if isinstance(k, str) and k.endswith("UsageDescription") and isinstance(v, str):
                        privacy.setdefault(k, v)
                ext_exec = ext_info.get("CFBundleExecutable")
                if isinstance(ext_exec, str) and (ext_dir + ext_exec) in zf.namelist():
                    entitlements.update(extract_entitlements_from_macho(zf.read(ext_dir + ext_exec)))

        icon_bytes = pick_icon_bytes(zf, app_dir, info)

    return {
        "bundleIdentifier": bundle_id,
        "version": version,
        "buildVersion": build_version,
        "name": display_name,
        "minOSVersion": min_os,
        "appPermissions": {
            "entitlements": sorted(entitlements),
            "privacy": dict(sorted(privacy.items())),
        },
        "iconBytes": icon_bytes,
    }


def resolve_icon_base_url(settings: dict[str, Any]) -> str:
    explicit = (settings.get("source_branch_url") or "").strip().rstrip("/")
    if explicit:
        return f"{explicit}/icons"
    gh_repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    branch = (settings.get("branch") or "main").strip()
    if gh_repo:
        return f"https://raw.githubusercontent.com/{gh_repo}/{branch}/icons"
    return ""


def clean_release_notes(text: str | None, limit: int = 1200) -> str:
    if not text:
        return ""
    cleaned = text.strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit].rstrip() + "\n..."
    return cleaned


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path: Path, data: Any) -> None:
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")


def main() -> int:
    config = load_json(CONFIG_PATH, {})
    source_meta = config.get("source", {})
    settings = config.get("settings", {})
    entries = config.get("apps", [])
    max_versions = int(settings.get("max_versions", 5))
    icon_base_url = resolve_icon_base_url(settings)

    cache: dict[str, Any] = load_json(CACHE_PATH, {})
    new_cache: dict[str, Any] = {}
    apps_out: list[dict[str, Any]] = []

    ICONS_DIR.mkdir(parents=True, exist_ok=True)

    for entry in entries:
        repo = entry["repo"].strip()
        asset_regex = entry.get("asset_regex", r"\.ipa$")
        include_prerelease = bool(entry.get("include_prerelease", False))
        prev = cache.get(repo)

        log(f"==> Checking {repo}")
        try:
            repo_info = http_get_json(f"{GITHUB_API}/repos/{repo}")
            found = find_target_release(repo, asset_regex, include_prerelease)
        except Exception as exc:
            log(f"  [WARN] 获取 {repo} 失败: {exc}")
            if prev and "app" in prev:
                log("  [INFO] 保留上次缓存条目")
                new_cache[repo] = prev
                apps_out.append(prev["app"])
            continue

        if found is None:
            log(f"  [SKIP] {repo} 最新 Release 中没有匹配 {asset_regex} 的资产（可能仅提供 Android APK）")
            if prev and "app" in prev:
                new_cache[repo] = prev
                apps_out.append(prev["app"])
            continue

        rel, asset = found
        tag_name = rel.get("tag_name", "")
        asset_id = asset.get("id")
        asset_updated = asset.get("updated_at", "")
        cache_key = f"{tag_name}|{asset_id}|{asset_updated}"

        if prev and prev.get("cache_key") == cache_key and "app" in prev:
            log(f"  [OK] 无更新 ({tag_name})，复用缓存")
            app_obj = prev["app"]
            # Allow config metadata overrides to take effect without re-downloading IPA
            if entry.get("name"):
                app_obj["name"] = entry["name"]
            if entry.get("subtitle"):
                app_obj["subtitle"] = entry["subtitle"]
            if entry.get("description"):
                app_obj["localizedDescription"] = entry["description"]
            if entry.get("category"):
                app_obj["category"] = entry["category"]
            if entry.get("iconURL"):
                app_obj["iconURL"] = entry["iconURL"]
            if entry.get("tintColor"):
                app_obj["tintColor"] = entry["tintColor"]
            new_cache[repo] = prev
            apps_out.append(app_obj)
            continue

        download_url = asset["browser_download_url"]
        size = int(asset.get("size", 0))
        pub_date = rel.get("published_at") or rel.get("created_at") or ""
        notes = clean_release_notes(rel.get("body"))

        log(f"  [NEW] 发现新版 {tag_name} -> {asset['name']} ({size / 1024 / 1024:.1f} MB)，正在解析 IPA...")
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                ipa_path = Path(tmpdir) / asset["name"]
                download_file(download_url, ipa_path)
                meta = inspect_ipa(ipa_path)
        except Exception as exc:
            log(f"  [ERROR] 下载/解析 {asset['name']} 失败: {exc}")
            if prev and "app" in prev:
                log("  [INFO] 保留上次缓存条目")
                new_cache[repo] = prev
                apps_out.append(prev["app"])
            continue

        bundle_id = meta["bundleIdentifier"]
        safe_id = re.sub(r"[^A-Za-z0-9._-]", "_", bundle_id)
        icon_url = entry.get("iconURL", "")
        if not icon_url:
            if meta.get("iconBytes"):
                icon_file = ICONS_DIR / f"{safe_id}.png"
                icon_file.write_bytes(meta["iconBytes"])
                if icon_base_url:
                    icon_url = f"{icon_base_url}/{safe_id}.png"
            if not icon_url:
                icon_url = (repo_info.get("owner") or {}).get("avatar_url", "")

        new_version: dict[str, Any] = {
            "version": meta["version"],
            "buildVersion": meta["buildVersion"],
            "date": pub_date,
            "localizedDescription": notes or f"Release {tag_name}",
            "downloadURL": download_url,
            "size": size,
        }
        if meta.get("minOSVersion"):
            new_version["minOSVersion"] = meta["minOSVersion"]

        existing_versions: list[dict[str, Any]] = []
        if prev and "app" in prev:
            existing_versions = [
                v for v in prev["app"].get("versions", [])
                if v.get("downloadURL") != download_url
                and not (
                    v.get("version") == new_version["version"]
                    and v.get("buildVersion") == new_version["buildVersion"]
                )
            ]

        versions = ([new_version] + existing_versions)[:max_versions]
        developer = entry.get("developerName") or (repo_info.get("owner") or {}).get("login") or repo.split("/")[0]
        app_desc = (
            entry.get("description")
            or repo_info.get("description")
            or f"来自 GitHub: https://github.com/{repo}"
        )

        app_obj = {
            "name": entry.get("name") or meta["name"],
            "bundleIdentifier": bundle_id,
            "developerName": developer,
            "subtitle": entry.get("subtitle") or (repo_info.get("description") or "")[:80],
            "localizedDescription": app_desc,
            "iconURL": icon_url,
            "tintColor": entry.get("tintColor") or source_meta.get("tintColor") or "#4F46E5",
            "category": entry.get("category") or "other",
            "versions": versions,
            "appPermissions": meta["appPermissions"],
        }

        new_cache[repo] = {
            "cache_key": cache_key,
            "tag_name": tag_name,
            "asset_name": asset["name"],
            "app": app_obj,
        }
        apps_out.append(app_obj)
        log(f"  [DONE] {app_obj['name']} ({bundle_id}) v{meta['version']} ({meta['buildVersion']})")

    source_out: dict[str, Any] = {
        "name": source_meta.get("name", "My Personal IPA Source"),
        "subtitle": source_meta.get("subtitle", ""),
        "description": source_meta.get("description", ""),
        "tintColor": source_meta.get("tintColor", "#4F46E5"),
        "nsfw": bool(source_meta.get("nsfw", False)),
        "apps": apps_out,
        "news": [],
    }
    if source_meta.get("iconURL"):
        source_out["iconURL"] = source_meta["iconURL"]
    elif apps_out and apps_out[0].get("iconURL"):
        source_out["iconURL"] = apps_out[0]["iconURL"]
    if source_meta.get("website"):
        source_out["website"] = source_meta["website"]

    save_json(CACHE_PATH, new_cache)
    save_json(OUTPUT_PATH, source_out)
    log(f"==> Generated {OUTPUT_PATH.name} with {len(apps_out)} app(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
