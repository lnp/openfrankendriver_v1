#!/usr/bin/env python3
"""
OpenFrankenDriver Master Build System.

Automates:
1. Official NVIDIA driver extraction
2. Dynamic INF patching (Error 43 bypass + mutant GPU HWIDs)
3. Native debloat & Control Panel protection in DisplayDriver.nvi
4. Optional --slim trimming of NVIDIA App / telemetry bloat (preserving EULA/manifests)
5. Recursive security catalog generation (nv_disp.cat) & RFC3161 signing
6. Auto-compilation of install_helper.c (with prebuilt fallback)
7. Comprehensive pre-pack & post-sign smoke checks
8. Monolithic SFX assembly with dynamic PE/stub boundary detection
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import fnmatch
import glob
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

try:
    import pefile
except ImportError:
    pefile = None

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from inject import (
    _collect_delreg_sections,
    _is_rm1457588_enabled,
    _parse_inf_sections,
    _parse_existing_string_keys,
    inject,
    is_rm1457588_line,
    is_wsl_filename,
    iter_logical_lines,
    read_inf_text,
    strip_inf_comment,
)


TIMESTAMP_URLS = ("http://timestamp.digicert.com", "http://timestamp.sectigo.com")
COMPRESSED_EXT_MAP = {".dl_": ".dll", ".ex_": ".exe", ".sy_": ".sys"}
MSVC_RUNTIME_PREFIXES = ("vcruntime", "msvcp", "concrt", "vcomp")
NVCPL_REQUIRED_FILES = ("nvcplui.exe", "nvcpluir.dll", "nvImage.dll", "EULA.txt")
NVCPL_OPTIONAL_FILES = ("NvGpuUtilization.exe",)
WINDOWS_KIT_BIN_CANDIDATES = (
    r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64",
    r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64",
    r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.19041.0\x64",
)

SLIM_NON_NVI_PATHS = (
    "App",
    "App.exe",
    "Overlay",
    "Overlay.exe",
    "PPC",
    "NVPCF",
)

SLIM_KEEP_NVAPP_FALLBACK = {
    "privacypolicy",
    "unified_eula",
    "eula",
    "upgradeconsent",
    "eula.txt",
}

SLIM_KEEP_PREFIXES = (
    "display.driver",
    "display.physx",
    "physx",
    "hdaudio",
    "display.nvwmi",
    "msvcrt",
    "msvcruntime",
    "display.nvcpl",
    "frankendrivercert",
)


def _is_slim_kept_subpackage(name, keep_oem_infs=False):
    """Return True if a setup.cfg <sub-package> belongs to the minimal core allowlist."""
    low = (name or "").strip().lower()
    if not low:
        return False
    if low.startswith(SLIM_KEEP_PREFIXES):
        return True
    if keep_oem_infs and (low in ("display.ppc", "nvpcf") or low.startswith(("display.ppc.", "nvpcf."))):
        return True
    return False

def find_tool(name, default_candidates):
    """Locate a required Windows/build tool by candidate paths or PATH."""
    for candidate in default_candidates:
        if os.path.isfile(candidate):
            return candidate
    return shutil.which(name)


def find_sdk_tool(name):
    """Locate a Windows SDK x64 utility (signtool.exe / makecat.exe)."""
    return find_tool(name, [os.path.join(d, name) for d in WINDOWS_KIT_BIN_CANDIDATES])


def _add_compressed_aliases(names, fname_low):
    """Add lowercase filename plus decompressed .dll/.exe/.sys alias when applicable."""
    names.add(fname_low)
    stem, suf = os.path.splitext(fname_low)
    if suf in COMPRESSED_EXT_MAP:
        names.add(stem + COMPRESSED_EXT_MAP[suf])


def _collect_driver_filenames(driver_dir):
    """Return lowercase filenames in driver_dir including decompressed .dll/.exe/.sys aliases."""
    names = set()
    if os.path.isdir(driver_dir):
        for _, _, files in os.walk(driver_dir):
            for fname in files:
                _add_compressed_aliases(names, fname.lower())
    return names


def _is_host_system_dll(sys32_dir, dll_low):
    """Return True if dll_low exists in System32 and is an OS DLL (not MSVC CRT or GPU vendor/runtime DLL)."""
    if not dll_low or dll_low.startswith(MSVC_RUNTIME_PREFIXES) or dll_low.startswith("nv") or dll_low in ("vulkan-1.dll", "opencl.dll"):
        return False
    return os.path.isfile(os.path.join(sys32_dir, dll_low))


def verify_cer_in_root_store(cer_path):
    """Verify public .cer is trusted in LocalMachine\\Root before unpacking multi-GB payloads."""
    cer_ps = cer_path.replace("'", "''")
    ps_cmd = (
        f"$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{cer_ps}'); "
        "if (-not (Test-Path ('Cert:\\LocalMachine\\Root\\' + $c.Thumbprint))) { exit 2 }"
    )
    res = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_cmd],
        capture_output=True,
        text=True,
    )
    if res.returncode == 2:
        sys.exit(
            f"[-] Error: Signing certificate '{cer_path}' is NOT installed in LocalMachine\\Root store.\n"
            f"    Install it first (certutil -addstore -f Root \"{cer_path}\") so signtool verify /pa can pass."
        )
    if res.returncode != 0:
        err_detail = (res.stderr or res.stdout or "").strip()
        sys.exit(f"[-] Error: Failed to verify certificate '{cer_path}' in Root store (exit {res.returncode}): {err_detail}")


def sign_file(signtool, pfx_path, pfx_pass, target_path):
    """Sign a file with SHA256 Authenticode, retrying across fallback RFC3161 TSA servers."""
    last_err = ""
    for tsa_url in TIMESTAMP_URLS:
        res = subprocess.run(
            [signtool, "sign", "/f", pfx_path, "/p", pfx_pass, "/fd", "SHA256", "/tr", tsa_url, "/td", "SHA256", target_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode == 0:
            out = (res.stdout or "").strip()
            if out:
                print(out)
            return
        last_err = f"{tsa_url}: {((res.stderr or '') + ' ' + (res.stdout or '')).strip()}"
        print(f"[!] Timestamp server failed ({tsa_url}), retrying fallback...")
    raise RuntimeError(f"signtool failed for {target_path} across all TSA servers ({last_err})")


def resolve_signing_certs(args, repo_dir):
    """Locate .pfx/.cer signing certificates, auto-generating local cert if omitted."""
    pfx_path = args.pfx
    cer_path = getattr(args, "cer", None)

    if not pfx_path:
        default_pfx = os.path.join(repo_dir, "certs", "OpenFrankenDriver.pfx")
        if os.path.exists(default_pfx):
            pfx_path = default_pfx
            cer_path = cer_path or os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer")
        else:
            create_script = os.path.join(repo_dir, "scripts", "create_cert.ps1")
            if os.path.isfile(create_script):
                print("[*] No local .pfx found; generating self-signed certificate via create_cert.ps1...")
                subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", create_script, "-Password", args.pfx_pass],
                    check=True,
                )
                if os.path.isfile(default_pfx):
                    pfx_path = default_pfx
                    cer_path = cer_path or os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer")

    if not pfx_path or not os.path.isfile(pfx_path):
        sys.exit("[-] Error: Code signing .pfx certificate not found. Pass --pfx.")

    if not cer_path or not os.path.isfile(cer_path):
        cand = os.path.splitext(pfx_path)[0] + ".cer"
        if not cer_path and os.path.isfile(cand):
            cer_path = cand
        elif not args.pfx and os.path.isfile(os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer")):
            cer_path = os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer")
        else:
            sys.exit(f"[-] Error: Matching .cer certificate not found for {pfx_path} (pass --cer).")

    return pfx_path, cer_path


def _assert_x64_pe(pe_path):
    """Verify binary is an AMD64 (0x8664) PE executable so 32-bit WOW64 redirection cannot happen."""
    with open(pe_path, "rb") as f:
        dos = f.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            raise RuntimeError(f"{pe_path} is not a valid PE executable")
        pe_off = struct.unpack_from("<I", dos, 0x3C)[0]
        f.seek(pe_off)
        hdr = f.read(6)
        if len(hdr) < 6 or hdr[:4] != b"PE\x00\x00":
            raise RuntimeError(f"{pe_path} has invalid PE header")
        machine = struct.unpack_from("<H", hdr, 4)[0]
    if machine != 0x8664:
        raise RuntimeError(f"{pe_path} must be x64 (0x8664), got machine=0x{machine:04x}")


def compile_install_helper(repo_dir, out_dir, rebuild=False):
    """Copy prebuilt src/install_helper.exe, invoking src/build_helper.bat only on --rebuild-helper or when missing."""
    src_dir = os.path.join(repo_dir, "src")
    c_src = os.path.join(src_dir, "install_helper.c")
    prebuilt_exe = os.path.join(src_dir, "install_helper.exe")
    bat_script = os.path.join(src_dir, "build_helper.bat")
    compiled_exe = os.path.join(out_dir, "install_helper.exe")

    if rebuild or not os.path.isfile(prebuilt_exe):
        if not (os.path.isfile(c_src) and os.path.isfile(bat_script)):
            sys.exit("[-] Error: src/install_helper.exe not found and src/build_helper.bat unavailable.")
        res = subprocess.run(["cmd", "/c", bat_script], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if res.returncode != 0 or not os.path.isfile(prebuilt_exe):
            err_msg = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
            raise RuntimeError(f"build_helper.bat failed (rc={res.returncode}):\n{err_msg}")
        print("[+] Compiled fresh install_helper.exe via src/build_helper.bat.")
    else:
        if os.path.isfile(c_src) and os.path.getmtime(c_src) > os.path.getmtime(prebuilt_exe):
            print("[!] WARNING: src/install_helper.c is newer than src/install_helper.exe (pass --rebuild-helper to recompile).")
        print("[*] Using prebuilt src/install_helper.exe.")

    _assert_x64_pe(prebuilt_exe)
    shutil.copy2(prebuilt_exe, compiled_exe)
    return compiled_exe


def _read_xml(path):
    """Parse an XML manifest file into an ElementTree root (auto-detecting UTF-8/UTF-16 BOM)."""
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    return ET.fromstring(text)


def _write_xml(root, path):
    """Serialize an ElementTree root cleanly with tab indentation and UTF-8 declaration."""
    ET.indent(root, space="\t")
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    with open(path, "wb") as f:
        f.write(xml_bytes + b"\n")


def _remove_matching_children(parent, predicate):
    """Recursively remove child elements matching predicate(elem); return count removed."""
    removed = 0
    for child in list(parent):
        if predicate(child):
            parent.remove(child)
            removed += 1
        else:
            removed += _remove_matching_children(child, predicate)
    return removed


def _unwrap_matching_if(parent, filter_name, phase_names):
    """Extract only matching phase elements out of <if> matching filter_name (str, callable, or None)."""
    unwrapped = 0
    for idx in range(len(parent) - 1, -1, -1):
        child = parent[idx]
        flt = child.attrib.get("filter")
        flt_match = filter_name is None or (filter_name(flt) if callable(filter_name) else flt == filter_name)
        if child.tag.lower() == "if" and flt_match:
            moved = [sub for sub in list(child) if sub.attrib.get("phase") in phase_names]
            if moved:
                for offset, sub in enumerate(moved):
                    child.remove(sub)
                    parent.insert(idx + offset, sub)
                if len(child) == 0:
                    parent.remove(child)
                unwrapped += len(moved)
                continue
        unwrapped += _unwrap_matching_if(child, filter_name, phase_names)
    return unwrapped


def _remove_nvi_manifest_files(root, removed_names):
    """Remove <file name="..."/> nodes matching removed_names (by exact relpath or basename)."""
    exact_rels = set()
    basenames = set()
    for name in removed_names:
        norm = name.replace("/", "\\").strip().lower()
        if "\\" in norm:
            exact_rels.add(norm)
        else:
            basenames.add(norm)
    if not exact_rels and not basenames:
        return 0

    removed_count = 0
    for manifest in root.findall(".//manifest"):
        def _matches(elem):
            if elem.tag.lower() != "file":
                return False
            raw = elem.attrib.get("name", "").replace("/", "\\").strip().lower()
            if not raw:
                return False
            if raw in exact_rels:
                return True
            return raw.split("\\")[-1] in basenames

        removed_count += _remove_matching_children(manifest, _matches)
    return removed_count


def strip_display_driver_bloat(unpack_dir, keep_oem_infs, keep_wsl, preserve_infs=None):
    """Remove unused OEM/laptop INFs and/or WSL2 Linux binaries from Display.Driver and DisplayDriver.nvi."""
    driver_dir = os.path.join(unpack_dir, "Display.Driver")
    removed_files = []
    preserved_low = {p.lower() for p in (preserve_infs or ())} | {"nv_dispi.inf"}

    if not keep_oem_infs:
        oem_infs = [
            f for f in os.listdir(driver_dir)
            if f.lower().endswith(".inf") and f.lower() not in preserved_low
        ]
        for fname in oem_infs:
            os.remove(os.path.join(driver_dir, fname))
            removed_files.append(fname)
        print(f"[+] Stripped {len(oem_infs)} OEM/laptop INF files (kept nv_dispi.inf).")

    if not keep_wsl:
        wsl_count = 0
        wsl_bytes = 0
        for root, _, files in os.walk(driver_dir):
            for fname in files:
                if is_wsl_filename(fname):
                    fpath = os.path.join(root, fname)
                    wsl_bytes += os.path.getsize(fpath)
                    os.remove(fpath)
                    rel = os.path.relpath(fpath, driver_dir)
                    removed_files.append(rel)
                    wsl_count += 1
        print(f"[+] Stripped {wsl_count} WSL2/Linux binaries ({wsl_bytes / (1024 * 1024):.1f} MB).")

    if removed_files:
        nvi_path = os.path.join(driver_dir, "DisplayDriver.nvi")
        if os.path.isfile(nvi_path):
            root = _read_xml(nvi_path)
            _remove_nvi_manifest_files(root, removed_files)
            _write_xml(root, nvi_path)


def patch_display_driver_nvi(unpack_dir, keep_telemetry):
    """Disable removeCPLInstallData / Store AppX DISM / PowerShell stalls via XML DOM."""
    target_nvi = os.path.join(unpack_dir, "Display.Driver", "DisplayDriver.nvi")
    if not os.path.isfile(target_nvi):
        return

    root = _read_xml(target_nvi)

    # 1. Neutralize DisplayDriverExt.dll's forced removal of nvcplui.exe
    cpl_removed = _remove_matching_children(
        root,
        lambda el: el.tag.lower() == "custom" and el.attrib.get("phase") == "removeCPLInstallData",
    )
    if cpl_removed:
        print("[+] Removed removeCPLInstallData phase in DisplayDriver.nvi")
    else:
        print("[!] Warning: removeCPLInstallData phase not found in DisplayDriver.nvi (verify manually).")

    # 2. Remove Store NVCPL AppX manifest entries, DISM phase, and synchronous PowerShell cleanup
    appx_files_removed = 0
    for manifest in root.findall(".//manifest"):
        appx_files_removed += _remove_matching_children(
            manifest,
            lambda el: el.tag.lower() == "file" and el.attrib.get("name", "").replace("/", "\\").lower().startswith("nvcpl\\"),
        )
    appx_phases_removed = _remove_matching_children(
        root,
        lambda el: el.tag.lower() in ("exe", "setpropertyif")
        and el.attrib.get("phase")
        in (
            "cplAppxPackageInstall",
            "removeUserInstalledNVCPLAppx",
            "CheckIfNvCplUIPresent",
            "removeStoreCPLAppIfNvCplUiPresent",
        ),
    )
    store_unwrapped = 0
    phases_el = root.find("phases")
    if phases_el is not None:
        store_unwrapped = _unwrap_matching_if(
            phases_el,
            lambda flt: str(flt or "").lower().startswith("!is"),
            {"removeStoreCPLApp", "deleteStoreAppRegKeys"},
        )
        for el in phases_el.iter():
            if el.attrib.get("phase") in ("removeStoreCPLApp", "deleteStoreAppRegKeys"):
                el.set("onError", "ignore")
    for str_el in root.findall("./strings//string"):
        if str_el.attrib.get("name") == "cplStoreAppUninstallArg":
            val = str_el.attrib.get("value", "")
            low_val = val.lower()
            has_prov = "remove-appxprovisionedpackage" in low_val
            has_appx = "remove-appxpackage" in low_val
            quiet_ok = low_val.count("silentlycontinue") >= 2 and "-erroraction stop" not in low_val
            if not (has_prov and has_appx and quiet_ok):
                str_el.set(
                    "value",
                    (
                        "Get-AppxPackage -AllUsers '*NVIDIACorp.NVIDIAControlPanel*' -ErrorAction SilentlyContinue | "
                        "Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue; "
                        "Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | "
                        "Where-Object { $_.PackageName -like '*NVIDIACorp.NVIDIAControlPanel*' } | "
                        "Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue"
                    ),
                )
    if appx_files_removed or appx_phases_removed or store_unwrapped:
        print(
            "[+] Removed Store AppX payload/Dism.exe phase and enabled unconditional DCH Store NVCPL cleanup"
        )

    # 3. Telemetry & NGX OTA debloat
    if not keep_telemetry:
        ngx_removed = _remove_matching_children(
            root,
            lambda el: el.tag.lower() in ("custom", "exe") and (
                el.attrib.get("phase") == "NGXUpdater" or el.attrib.get("action") == "invokeNGXUpdater"
            ),
        )
        if ngx_removed:
            print("[+] Removed online NGXUpdater phase in DisplayDriver.nvi")

        phases = root.find("phases")
        if phases is None:
            raise RuntimeError("Missing <phases> element in DisplayDriver.nvi!")
        already = any(el.attrib.get("phase") == "disableNvtoppsSSDBug" for el in phases)
        if not already:
            ssd_el = ET.Element("standard", {"phase": "disableNvtoppsSSDBug", "onError": "ignore", "when": "install"})
            for subkey in ("_nvtopps", "NvTopps"):
                ET.SubElement(
                    ssd_el,
                    "addRegistry",
                    {
                        "keyName": rf"${{{{serviceHiveRegistryPath}}}}\${{{{DisplayContainerServiceName}}}}\Parameters\LocalSystem\{subkey}",
                        "valueName": "DisableLoad",
                        "value": "1",
                        "type": "REG_DWORD",
                    },
                )
            phases.insert(0, ssd_el)
            print("[+] Injected native telemetry debloat & SSD wear protection into DisplayDriver.nvi")
    else:
        print("[*] Skipping telemetry/NGX debloat (--keep-telemetry specified).")

    _write_xml(root, target_nvi)


def _resolve_catalog_filename(driver_dir):
    """Read CatalogFile= from [Version] in nv_dispi.inf, defaulting to nv_disp.cat."""
    inf_path = os.path.join(driver_dir, "nv_dispi.inf")
    if os.path.isfile(inf_path):
        inf_text, _ = read_inf_text(inf_path)
        ver_lines = _parse_inf_sections(inf_text.splitlines()).get("version", [])
        for logical, _ in iter_logical_lines(ver_lines):
            m = re.match(r"^\s*CatalogFile(?:\.[^=]+)?\s*=\s*(.+)$", logical, re.IGNORECASE)
            if m:
                val = m.group(1).strip().strip('"')
                if val:
                    return os.path.basename(val)
    return "nv_disp.cat"


def generate_security_catalog(unpack_dir, makecat, signtool, pfx_path, pfx_pass):
    """Expand compressed payloads temporarily, build security catalog from INF CatalogFile=, and sign with RFC3161."""
    driver_dir = os.path.join(unpack_dir, "Display.Driver")
    cat_name = _resolve_catalog_filename(driver_dir)
    cdf_name = f"{os.path.splitext(cat_name)[0]}.cdf"
    cdf_path = os.path.join(driver_dir, cdf_name)
    cat_path = os.path.join(driver_dir, cat_name)

    # Temporarily expand .dl_ / .ex_ / .sy_ so makecat hashes uncompressed destination binaries
    # while keeping original compressed files intact for DisplayDriver.nvi's <manifest>.
    temp_expanded_files = []
    try:
        unknown_compressed = [
            os.path.relpath(os.path.join(root, fname), driver_dir)
            for root, _, files in os.walk(driver_dir)
            for fname in files
            if re.search(r"\.[a-z0-9]{2}_$", fname, re.I) and os.path.splitext(fname.lower())[1] not in COMPRESSED_EXT_MAP
        ]
        if unknown_compressed:
            raise RuntimeError(f"Unsupported compressed extension(s) for catalog hashing: {unknown_compressed}")

        expand_jobs = []
        for root, _, files in os.walk(driver_dir):
            for fname in files:
                low = fname.lower()
                suffix = os.path.splitext(low)[1]
                if suffix in COMPRESSED_EXT_MAP:
                    comp_path = os.path.join(root, fname)
                    decomp_name = os.path.splitext(fname)[0] + COMPRESSED_EXT_MAP[suffix]
                    decomp_path = os.path.join(root, decomp_name)
                    if not os.path.exists(decomp_path):
                        print(f"[*] Temporarily expanding for catalog hash: {fname} -> {decomp_name}")
                        expand_jobs.append((comp_path, decomp_path))
                        temp_expanded_files.append(decomp_path)
        if expand_jobs:
            with ThreadPoolExecutor(max_workers=min(8, len(expand_jobs))) as pool:
                list(pool.map(lambda job: subprocess.run(["expand", job[0], job[1]], check=True, stdout=subprocess.DEVNULL), expand_jobs))

        raw_files = []
        skip_names = {cat_name.lower(), cdf_name.lower(), "makecat.exe"}
        for root, _, files in os.walk(driver_dir):
            for fname in files:
                if fname.lower() in skip_names:
                    continue
                rel = os.path.relpath(os.path.join(root, fname), driver_dir)
                raw_files.append((fname, rel))

        name_counts = Counter(fname.lower() for fname, _ in raw_files)
        used_tags = set()
        with open(cdf_path, "w", encoding="utf-8") as f_cdf:
            f_cdf.write(f"[CatalogHeader]\nName={cat_name}\nResultDir=.\nCatalogVersion=2\nHashAlgorithms=SHA256\n\n[CatalogFiles]\n")
            for idx, (fname, relpath) in enumerate(sorted(raw_files, key=lambda x: x[1])):
                tag = f"F{idx:04d}_{fname}" if name_counts[fname.lower()] > 1 else fname
                while tag.lower() in used_tags:
                    tag = f"F{idx:04d}_{tag}"
                used_tags.add(tag.lower())
                f_cdf.write(f"<HASH>{tag}={relpath}\n")

        subprocess.run([makecat, "-v", cdf_name], cwd=driver_dir, check=True)
    finally:
        for tmp_f in temp_expanded_files:
            if os.path.exists(tmp_f):
                os.remove(tmp_f)
        if os.path.exists(cdf_path):
            os.remove(cdf_path)

    print(f"[*] Signing {cat_name} with RFC3161 timestamp...")
    sign_file(signtool, pfx_path, pfx_pass, cat_path)


def _read_pe_imports(pe_path):
    """Return lowercase imported & delay-imported DLL names for a PE file."""
    pe = pefile.PE(pe_path, fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            ]
        )
        entries = list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])) + list(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))
        return [e.dll.decode("ascii", errors="ignore").lower() for e in entries if e.dll]
    finally:
        pe.close()


_NON_X64_BUNDLE_ARCH_RE = re.compile(r"(?:^|[_.-])(?:x86(?!_64)|arm|arm64)(?:[_.-]|$)", re.IGNORECASE)


def _extract_nvcpl_payload(store_nvcpl_dir, nvcpl_pkg_dir, required_files, optional_files=NVCPL_OPTIONAL_FILES, custom_source=None):
    """Extract classic Win32 NVCPL files from .appx/.msix/.bundle or --nvcpl-source dir/package."""

    def _deploy_and_scan(exact_map, base_map, read_member_bytes):
        resolved = {}
        for req in required_files:
            key = req.lower()
            hit = exact_map.get(key) or base_map.get(key)
            if not hit:
                return False
            resolved[req] = hit
        mui_entries = [n for n in exact_map if n.endswith(".mui")]
        if mui_entries:
            raise RuntimeError(f"Control Panel package uses .mui localization files ({mui_entries[0]}); update NVCPL extractor!")
        for opt in (optional_files or ()):
            key = opt.lower()
            hit = exact_map.get(key) or base_map.get(key)
            if hit:
                resolved[opt] = hit

        for out_name, member in resolved.items():
            dst_path = os.path.join(nvcpl_pkg_dir, out_name)
            with open(dst_path, "wb") as out_f:
                out_f.write(read_member_bytes(member))

        if pefile is not None:
            extracted_low = {k.lower() for k in resolved}
            queue = [os.path.join(nvcpl_pkg_dir, k) for k in resolved if k.lower().endswith((".exe", ".dll"))]
            while queue:
                bin_path = queue.pop(0)
                try:
                    imp_dlls = _read_pe_imports(bin_path)
                except Exception as exc:
                    print(f"[!] Warning: skipped PE import BFS for {os.path.basename(bin_path)}: {exc}")
                    continue
                for low in imp_dlls:
                    if not low or low in extracted_low or low.endswith("_app.dll"):
                        continue
                    hit = exact_map.get(low) or base_map.get(low)
                    if hit:
                        extra_name = os.path.basename(hit)
                        extra_dst = os.path.join(nvcpl_pkg_dir, extra_name)
                        with open(extra_dst, "wb") as out_f:
                            out_f.write(read_member_bytes(hit))
                        extracted_low.add(low)
                        queue.append(extra_dst)
        return True

    if custom_source:
        if not os.path.exists(custom_source):
            raise RuntimeError(f"--nvcpl-source path does not exist: {custom_source}")
        if os.path.isdir(custom_source):
            exact_map = {}
            base_map = {}
            dir_entries = []
            for root, _, files in os.walk(custom_source):
                for fn in files:
                    rel = os.path.relpath(os.path.join(root, fn), custom_source).replace("\\", "/")
                    dir_entries.append((rel, fn))
            for rel, fn in sorted(dir_entries, key=lambda x: (x[0].count("/"), len(x[0]), x[0].lower())):
                exact_map[rel.lower()] = rel
                base_map.setdefault(fn.lower(), rel)
            def _read_dir_file(rel):
                with open(os.path.join(custom_source, rel), "rb") as rf:
                    return rf.read()

            if _deploy_and_scan(exact_map, base_map, _read_dir_file):
                print(f"[+] Extracted Win32 NVCPL from custom directory: {custom_source}")
                return None
            pkg_candidates = sorted(
                p for ext in ("*.appx", "*.msix", "*.appxbundle", "*.msixbundle")
                for p in glob.glob(os.path.join(custom_source, ext))
            )
        else:
            pkg_candidates = [custom_source]
    else:
        pkg_candidates = sorted(
            p for ext in ("*.appx", "*.msix", "*.appxbundle", "*.msixbundle")
            for p in glob.glob(os.path.join(store_nvcpl_dir, ext))
        )

    if not pkg_candidates:
        raise RuntimeError("No Control Panel .appx/.msix/.bundle (or valid --nvcpl-source) found!")

    # Prefer packages matching NVIDIAControlPanel or containing nvcplui.exe (skip VCLibs etc.)
    pkg_candidates.sort(key=lambda p: (0 if "nvcpl" in os.path.basename(p).lower() or "controlpanel" in os.path.basename(p).lower() else 1, os.path.basename(p).lower()))

    def _index_zip_entries(zf):
        exact_map = {}
        base_map = {}
        for n in sorted(zf.namelist(), key=lambda x: (x.count("/"), len(x))):
            if n.endswith("/") or n.lower().startswith(("appxmetadata/", "meta-inf/")):
                continue
            low = n.lower()
            exact_map[low] = n
            base_map.setdefault(os.path.basename(low), n)
        return exact_map, base_map

    def _try_extract_from_zip(zf):
        exact_map, base_map = _index_zip_entries(zf)
        if not _deploy_and_scan(exact_map, base_map, zf.read):
            return False, None
        cpl_ver = None
        manifest_member = exact_map.get("appxmanifest.xml") or base_map.get("appxmanifest.xml")
        if manifest_member:
            man_root = ET.fromstring(zf.read(manifest_member).decode("utf-8-sig", errors="ignore"))
            for el in man_root.iter():
                if el.tag.endswith("Identity") and "Version" in el.attrib:
                    cpl_ver = el.attrib["Version"]
                    break
        return True, cpl_ver

    for pkg_path in pkg_candidates:
        low = pkg_path.lower()
        with zipfile.ZipFile(pkg_path, "r") as zf:
            if low.endswith("bundle"):
                inner_pkgs = [
                    n for n in zf.namelist()
                    if n.lower().endswith((".appx", ".msix")) and not _NON_X64_BUNDLE_ARCH_RE.search(os.path.splitext(os.path.basename(n))[0])
                ]
                inner_pkgs.sort(key=lambda n: (0 if ("x64" in n.lower() or "amd64" in n.lower()) else 1, n.lower()))
                for inner in inner_pkgs:
                    with zipfile.ZipFile(io.BytesIO(zf.read(inner)), "r") as inner_zf:
                        ok, ver = _try_extract_from_zip(inner_zf)
                        if ok:
                            print(f"[+] Extracted Win32 NVCPL from bundle member: {os.path.basename(pkg_path)} -> {inner}")
                            return ver
            else:
                ok, ver = _try_extract_from_zip(zf)
                if ok:
                    print(f"[+] Extracted Win32 NVCPL from package: {os.path.basename(pkg_path)}")
                    return ver

    raise RuntimeError(f"None of {pkg_candidates} contained all required NVCPL files: {required_files}")


def _verify_nvcpl_pe_imports(nvcpl_pkg_dir, allow_msvcrt=True):
    """Verify x64 machine for executables and regular/delay imports of extracted NVCPL binaries without DriverStore fallback."""
    if pefile is None:
        raise RuntimeError("Install pefile (`pip install pefile`) to verify Display.NVCPL PE imports.")
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    local_bins = {f.lower() for f in os.listdir(nvcpl_pkg_dir)}

    for fname in sorted(os.listdir(nvcpl_pkg_dir)):
        if not fname.lower().endswith((".exe", ".dll")):
            continue
        fpath = os.path.join(nvcpl_pkg_dir, fname)
        if fname.lower().endswith(".exe"):
            _assert_x64_pe(fpath)
        for dll in _read_pe_imports(fpath):
            if dll.endswith("_app.dll"):
                raise RuntimeError(f"Display.NVCPL PE import check failed: {fname} imports UWP-only DLL '{dll}'!")
            if dll in local_bins:
                continue
            if dll.startswith(("api-ms-win-", "ext-ms-win-", "ucrtbase")):
                continue
            if dll.startswith(MSVC_RUNTIME_PREFIXES):
                if allow_msvcrt:
                    continue
                raise RuntimeError(f"Display.NVCPL PE import check failed: {fname} imports '{dll}' without MSVCRuntime or local copy!")
            if _is_host_system_dll(sys32, dll):
                continue
            raise RuntimeError(f"Display.NVCPL PE import check failed: {fname} imports missing DLL '{dll}'!")


def _compute_nvcpl_nvi_version(cpl_version, driver_version=None):
    """Differentiate Display.NVCPL version per driver build monotonically inside dotted u16 fields."""
    parts = [p for p in str(cpl_version or "").strip().split(".") if p.isdigit()]
    if len(parts) < 3 or not driver_version:
        return cpl_version
    ver_m = re.match(r"^\s*(\d{3,4})\.(\d{2})\s*$", str(driver_version))
    if ver_m:
        major, minor = int(ver_m.group(1)), int(ver_m.group(2))
        raw_tag = (major - 500) * 100 + minor if major >= 500 else major * 100 + minor
    else:
        digits = "".join(ch for ch in str(driver_version) if ch.isdigit())
        if not digits:
            return cpl_version
        raw_tag = int(digits)
    tag = min(max(raw_tag, 1), 65535)
    return f"{parts[0]}.{parts[1]}.{parts[2]}.{tag}"


def _compute_cert_nvi_version(driver_version=None, now=None):
    """Build monotonic timestamp-based FrankenDriverCert version inside dotted u16 fields."""
    now = now or datetime.now()
    mmdd = now.month * 100 + now.day
    hhmm = now.hour * 100 + now.minute
    return f"{now.year}.{mmdd}.{hhmm}.{now.second}"


def _resolve_driver_version(orig_exe, unpack_dir):
    """Resolve driver version string (e.g. '621.40') from filename or setup.cfg."""
    ver_match = re.search(r"(\d{3,4}\.\d{2})", os.path.basename(orig_exe))
    if ver_match:
        return ver_match.group(1)
    cfg_ver = _read_xml(os.path.join(unpack_dir, "setup.cfg")).attrib.get("version", "")
    cfg_match = re.search(r"(\d{3,4}\.\d{2})", cfg_ver)
    return cfg_match.group(1) if cfg_match else (cfg_ver or "custom")


def _has_msvcrt_subpackage(cfg_root):
    """Return True if setup.cfg contains an MSVCRuntime subpackage."""
    return any(
        "msvcrt" in (sp.attrib.get("name", "").lower()) or "msvcruntime" in (sp.attrib.get("name", "").lower())
        for sp in cfg_root.findall("./install/sub-package")
    )


def integrate_custom_subpackages(
    unpack_dir,
    repo_dir,
    cer_path,
    signtool=None,
    pfx_path=None,
    pfx_pass="1234",
    driver_version=None,
    rebuild_helper=False,
    nvcpl_source=None,
):
    """Add FrankenDriverCert (monotonic timestamp-versioned) and standalone signed Win32 Display.NVCPL subpackages."""
    franken_pkg_dir = os.path.join(unpack_dir, "FrankenDriver")
    os.makedirs(franken_pkg_dir, exist_ok=True)
    dst_cer = os.path.join(franken_pkg_dir, "FrankenDriver.cer")
    shutil.copy2(cer_path, dst_cer)
    franken_nvi_dst = os.path.join(franken_pkg_dir, "FrankenDriver.nvi")
    shutil.copy2(os.path.join(repo_dir, "src", "FrankenDriver.nvi"), franken_nvi_dst)

    cert_ver = _compute_cert_nvi_version(driver_version=driver_version)
    franken_root = _read_xml(franken_nvi_dst)
    for st in franken_root.findall("./strings/string"):
        if st.attrib.get("name") == "version":
            st.set("value", cert_ver)
            break
    _write_xml(franken_root, franken_nvi_dst)

    nvcpl_pkg_dir = os.path.join(unpack_dir, "Display.NVCPL")
    os.makedirs(nvcpl_pkg_dir, exist_ok=True)

    store_nvcpl_dir = os.path.join(unpack_dir, "Display.Driver", "NVCPL")
    cpl_version = _extract_nvcpl_payload(store_nvcpl_dir, nvcpl_pkg_dir, NVCPL_REQUIRED_FILES, custom_source=nvcpl_source)

    helper_exe = compile_install_helper(repo_dir, nvcpl_pkg_dir, rebuild=rebuild_helper)
    if signtool and pfx_path:
        sign_file(signtool, pfx_path, pfx_pass, helper_exe)
    cfg_path = os.path.join(unpack_dir, "setup.cfg")
    allow_msvcrt = _has_msvcrt_subpackage(_read_xml(cfg_path)) if os.path.isfile(cfg_path) else True
    _verify_nvcpl_pe_imports(nvcpl_pkg_dir, allow_msvcrt=allow_msvcrt)

    # Delete redundant Store AppX payload now that Win32 NVCPL files are extracted
    if os.path.isdir(store_nvcpl_dir):
        shutil.rmtree(store_nvcpl_dir)
        print("[+] Removed redundant Display.Driver/NVCPL Store AppX folder.")

    nvcpl_nvi_src = os.path.join(repo_dir, "src", "NVCPL.nvi")
    if not os.path.isfile(nvcpl_nvi_src):
        raise RuntimeError(f"Missing {nvcpl_nvi_src}")
    nvcpl_nvi_dst = os.path.join(nvcpl_pkg_dir, "NVCPL.nvi")
    shutil.copy2(nvcpl_nvi_src, nvcpl_nvi_dst)
    nvcpl_root = _read_xml(nvcpl_nvi_dst)
    manifest_el = nvcpl_root.find("manifest")
    if manifest_el is not None:
        for ch in list(manifest_el):
            manifest_el.remove(ch)
        payload_names = sorted(
            f for f in os.listdir(nvcpl_pkg_dir)
            if os.path.isfile(os.path.join(nvcpl_pkg_dir, f)) and f.lower() not in ("nvcpl.nvi", "install_helper.exe")
        )
        for mf in ["NVCPL.nvi", "install_helper.exe", *payload_names]:
            ET.SubElement(manifest_el, "file", {"name": mf})
    template_ver = None
    strings_el = nvcpl_root.find("./strings")
    ver_text_el = None
    for st in nvcpl_root.findall("./strings/string"):
        if st.attrib.get("name") == "version":
            template_ver = st.attrib.get("value")
        elif st.attrib.get("name") == "versionText":
            ver_text_el = st
    base_cpl_ver = cpl_version or template_ver
    if base_cpl_ver:
        effective_nvcpl_ver = _compute_nvcpl_nvi_version(base_cpl_ver, driver_version)
        for st in nvcpl_root.findall("./strings/string"):
            if st.attrib.get("name") == "version":
                st.set("value", effective_nvcpl_ver)
                break
        if strings_el is not None:
            if ver_text_el is not None:
                ver_text_el.set("value", base_cpl_ver)
            elif effective_nvcpl_ver != base_cpl_ver:
                ET.SubElement(strings_el, "string", {"name": "versionText", "value": base_cpl_ver})
        src_desc = f"AppX {cpl_version}" if cpl_version else f"template {base_cpl_ver}"
        print(f"[+] Synced Display.NVCPL version: {effective_nvcpl_ver} ({src_desc})")
    _write_xml(nvcpl_root, nvcpl_nvi_dst)


def _resolve_setup_cfg_manifest_paths(cfg_root, locale_wildcard=False):
    """Resolve concrete (or wildcard) <manifest><file> relative paths from setup.cfg strings."""
    vars_map = {
        "InstallerDllDirectory": "NVI2",
        "ResourcesDirectory": "NVI2",
        "LocaleName": "*" if locale_wildcard else "en-US",
    }
    for str_el in cfg_root.findall("./strings//string"):
        name = str_el.attrib.get("name")
        val = str_el.attrib.get("value")
        if name and val is not None and name not in vars_map:
            vars_map[name] = val

    out = []
    for mf in cfg_root.findall(".//manifest/file"):
        raw = (mf.attrib.get("name", "") or "").strip()
        if not raw:
            continue
        resolved = raw
        for _ in range(3):
            if "${{" not in resolved:
                break
            resolved = re.sub(r"\$\{\{([^}]+)\}\}", lambda m: vars_map.get(m.group(1), m.group(0)), resolved)
        if "${{" in resolved:
            continue
        out.append(resolved.replace("/", "\\").lstrip("\\"))
    return out


def _collect_nvapp_keep_rules(unpack_dir):
    """Derive kept NvApp top-level names/globs from setup.cfg manifest refs (with safe fallback)."""
    exact_keep = set()
    pattern_keep = []
    cfg_path = os.path.join(unpack_dir, "setup.cfg")
    if os.path.isfile(cfg_path):
        try:
            cfg_root = _read_xml(cfg_path)
            for rel_norm in _resolve_setup_cfg_manifest_paths(cfg_root, locale_wildcard=True):
                low = rel_norm.lower()
                if low.startswith("nvapp\\"):
                    rest = low[len("nvapp\\"):]
                    top = rest.split("\\", 1)[0]
                    if not top:
                        continue
                    if "*" in top or "?" in top:
                        if top not in pattern_keep:
                            pattern_keep.append(top)
                    else:
                        exact_keep.add(top)
        except ET.ParseError:
            pass
    if not exact_keep and not pattern_keep:
        return set(SLIM_KEEP_NVAPP_FALLBACK), ["functionalconsent_*"]
    exact_keep.add("eula.txt")
    return exact_keep, pattern_keep


def apply_slim_trim(unpack_dir, removed_subpackages=None, keep_oem_infs=False):
    """Strip NVIDIA App / CEF / telemetry bloat driven by allowlist + setup.cfg manifest refs."""
    removed = 0
    explicit_removed = set(removed_subpackages or ())
    handled_dirs = set()

    # Auto-discover top-level package directories whose *.nvi belongs to a stripped subpackage
    for entry in sorted(os.listdir(unpack_dir)):
        sub_dir = os.path.join(unpack_dir, entry)
        if not os.path.isdir(sub_dir):
            continue
        matched = False
        for nvi_path in glob.glob(os.path.join(sub_dir, "*.nvi")):
            try:
                pkg_name = _read_xml(nvi_path).attrib.get("name", "")
            except ET.ParseError:
                continue
            if pkg_name and (pkg_name in explicit_removed or not _is_slim_kept_subpackage(pkg_name, keep_oem_infs=keep_oem_infs)):
                matched = True
                break
        if matched:
            handled_dirs.add(entry.lower())
            if entry.lower() == "nvapp":
                continue  # Handled below via setup.cfg manifest refs
            shutil.rmtree(sub_dir)
            removed += 1

    for rel in SLIM_NON_NVI_PATHS:
        if keep_oem_infs and rel.lower() in ("ppc", "nvpcf"):
            continue
        if rel.lower() in handled_dirs:
            continue
        target = os.path.join(unpack_dir, rel)
        if os.path.isdir(target):
            shutil.rmtree(target)
            removed += 1
        elif os.path.isfile(target):
            os.remove(target)
            removed += 1

    nvapp_dir = os.path.join(unpack_dir, "NvApp")
    if os.path.isdir(nvapp_dir):
        exact_keep, pattern_keep = _collect_nvapp_keep_rules(unpack_dir)
        for entry in os.listdir(nvapp_dir):
            low = entry.lower()
            keep = (low in exact_keep) or any(fnmatch.fnmatch(low, pat) for pat in pattern_keep)
            if not keep:
                p = os.path.join(nvapp_dir, entry)
                if os.path.isdir(p):
                    shutil.rmtree(p)
                else:
                    os.remove(p)
    print(f"[+] --slim trim complete ({removed} bloat packages removed; setup.cfg legal/consent manifests preserved).")


def _is_nvapp_subpackage(sp_elem):
    """Return True if <sub-package> is flagged with IsNvAppComponent=true in setup.cfg."""
    for b in sp_elem.findall("./properties/bool"):
        if b.attrib.get("name") == "IsNvAppComponent" and b.attrib.get("value", "").lower() == "true":
            return True
    return False


def update_setup_cfg(unpack_dir, slim, disable_presentations=True, keep_oem_infs=False):
    """Configure setup.cfg subpackages (allowlist in slim mode), dependencies, and offline presentation fallback."""
    cfg_path = os.path.join(unpack_dir, "setup.cfg")
    root = _read_xml(cfg_path)
    install_el = root.find("install")
    if install_el is None:
        raise RuntimeError("Missing <install> element in setup.cfg!")

    removed_pkgs = set()
    if slim:
        extra_stripped = []
        for sp in list(install_el.findall("sub-package")):
            name = sp.attrib.get("name", "")
            is_nvapp = _is_nvapp_subpackage(sp)
            if is_nvapp or not _is_slim_kept_subpackage(name, keep_oem_infs=keep_oem_infs):
                if not is_nvapp and name and name.lower() != "display.nvapp":
                    extra_stripped.append(name)
                install_el.remove(sp)
                if name:
                    removed_pkgs.add(name)
        if extra_stripped:
            print(f"[+] Slim allowlist stripped additional non-core subpackages: {extra_stripped}")

        # Clean non-critical dangling dependencies referencing stripped bloat subpackages; preserve 'requires' for smoke check
        for sp in install_el.findall("sub-package"):
            for deps in sp.findall("dependencies"):
                for pkg_dep in list(deps.findall("package")):
                    if pkg_dep.attrib.get("package") in removed_pkgs and pkg_dep.attrib.get("type") != "requires":
                        deps.remove(pkg_dep)

    if disable_presentations:
        inc_removed = _remove_matching_children(
            root,
            lambda el: el.tag.lower() == "include" and el.attrib.get("name", "").lower().endswith("presentations.cfg"),
        )
        _remove_nvi_manifest_files(root, ["presentations.cfg", "presentations.dll", "progress.htm"])
        removed_pres_files = 0
        for fname in ("presentations.cfg", "presentations.dll", "progress.htm"):
            p = os.path.join(unpack_dir, "NVI2", fname)
            if os.path.isfile(p):
                os.remove(p)
                removed_pres_files += 1
        if inc_removed or removed_pres_files:
            print("[+] Disabled online NVI2 presentations.cfg (offline UI fallback active).")

    existing_names = {sp.attrib.get("name") for sp in install_el.findall("sub-package")}
    children = list(install_el)
    dd_idx = next((i for i, ch in enumerate(children) if ch.tag == "sub-package" and ch.attrib.get("name") == "Display.Driver"), None)
    if dd_idx is None:
        raise RuntimeError("Missing <sub-package name='Display.Driver'> in setup.cfg!")
    dd_elem = children[dd_idx]

    if "Display.NVCPL" not in existing_names:
        install_el.insert(dd_idx, ET.Element("sub-package", {"name": "Display.NVCPL", "disposition": "default", "hidden": "false"}))
    if "FrankenDriverCert" not in existing_names:
        install_el.insert(dd_idx, ET.Element("sub-package", {"name": "FrankenDriverCert", "disposition": "critical", "hidden": "true"}))

    deps_el = dd_elem.find("dependencies")
    if deps_el is None:
        deps_el = ET.SubElement(dd_elem, "dependencies")
    existing_fd_deps = {d.attrib.get("type") for d in deps_el.findall("package") if d.attrib.get("package") == "FrankenDriverCert"}
    for dep_type in ("after", "requires"):
        if dep_type not in existing_fd_deps:
            ET.SubElement(deps_el, "package", {"package": "FrankenDriverCert", "type": dep_type})

    _write_xml(root, cfg_path)
    return removed_pkgs


def _apply_and_verify_manifests(target_dir, keep_telemetry, slim, keep_oem_infs):
    """Apply and verify DisplayDriver.nvi and setup.cfg DOM transforms immediately."""
    dd_nvi_path = os.path.join(target_dir, "Display.Driver", "DisplayDriver.nvi")
    cfg_path = os.path.join(target_dir, "setup.cfg")
    patch_display_driver_nvi(target_dir, keep_telemetry=keep_telemetry)
    if os.path.isfile(dd_nvi_path):
        _verify_display_driver_nvi_invariants(_read_xml(dd_nvi_path), keep_telemetry=keep_telemetry)
    removed_subpkgs = update_setup_cfg(target_dir, slim=slim, disable_presentations=slim, keep_oem_infs=keep_oem_infs)
    _verify_setup_cfg_invariants(_read_xml(cfg_path))
    return removed_subpkgs


def _verify_inf_consistency(driver_dir, inf_text, slim, keep_oem_infs, keep_wsl, known_driver_files=None):
    """Verify INF integrity, CopyFiles/CopyINF targets, Strings coverage, and trimming invariants."""
    raw_lines = inf_text.splitlines()
    active_lines = [strip_inf_comment(l).strip() for l in raw_lines]
    active_lines = [l for l in active_lines if l]
    active_text = "\n".join(active_lines)
    sections = _parse_inf_sections(raw_lines)
    delreg_secs = _collect_delreg_sections(sections)

    if not any(_is_rm1457588_enabled(l) for l in active_lines):
        raise RuntimeError("Smoke check failed: HKR,,RM1457588,...,1 missing or disabled in nv_dispi.inf!")

    bad_rm = []
    for sec_name, sec_lines in sections.items():
        if sec_name in delreg_secs:
            continue
        for raw_line in sec_lines:
            code = strip_inf_comment(raw_line).strip()
            if code and is_rm1457588_line(code) and not _is_rm1457588_enabled(code):
                bad_rm.append(code)
    if bad_rm:
        raise RuntimeError(f"Smoke check failed: conflicting non-1 RM1457588 directive in nv_dispi.inf: {bad_rm[0]}")

    copyinf_targets = _collect_copyinf_targets(inf_text)
    allowed_infs = {"nv_dispi.inf"} | copyinf_targets
    if not keep_oem_infs:
        leftover_infs = [
            f for f in os.listdir(driver_dir)
            if f.lower().endswith(".inf") and f.lower() not in allowed_infs
        ]
        if leftover_infs:
            raise RuntimeError(f"Smoke check failed: OEM INFs still present: {leftover_infs[:5]}")

    if not keep_wsl:
        for root, _, files in os.walk(driver_dir):
            for fname in files:
                if is_wsl_filename(fname):
                    raise RuntimeError(f"Smoke check failed: WSL2 binary still present: {fname}")
        if "usermodedrivernamewsl" in active_text.lower() or "vulkandrivernamewsl" in active_text.lower():
            raise RuntimeError("Smoke check failed: WSL2 directives still present in nv_dispi.inf!")

    present_files = set(known_driver_files) if known_driver_files is not None else _collect_driver_filenames(driver_dir)
    sibling_infs = set()
    if known_driver_files is None and os.path.basename(os.path.normpath(driver_dir)).lower() == "display.driver":
        unpack_parent = os.path.dirname(os.path.normpath(driver_dir))
        if os.path.isdir(unpack_parent):
            for entry in os.listdir(unpack_parent):
                sub = os.path.join(unpack_parent, entry)
                if os.path.isdir(sub) and entry.lower() != "display.driver":
                    for f in os.listdir(sub):
                        if f.lower().endswith(".inf"):
                            sibling_infs.add(f.lower())
    for logical, _ in iter_logical_lines(raw_lines):
        m_copyinf = re.match(r"^\s*CopyINF\s*=\s*(.+)$", logical, re.IGNORECASE)
        if m_copyinf:
            for raw_inf in m_copyinf.group(1).split(","):
                target_inf = raw_inf.strip().strip('"')
                if not target_inf:
                    continue
                low_inf = target_inf.lower()
                if slim and not keep_oem_infs and low_inf in ("nvpcf.inf", "nvppc.inf"):
                    raise RuntimeError(f"Smoke check failed: nvpcf.inf/nvppc.inf CopyINF still present in slim mode: {logical}")
                if not keep_oem_infs:
                    exists = (
                        (low_inf in present_files)
                        if known_driver_files is not None
                        else (os.path.isfile(os.path.join(driver_dir, target_inf)) or low_inf in sibling_infs)
                    )
                    if not exists:
                        raise RuntimeError(f"Smoke check failed: CopyINF target '{target_inf}' missing from Display.Driver!")

    defined_sections = set(sections.keys())
    for logical, _ in iter_logical_lines(raw_lines):
        m = re.match(r"^\s*CopyFiles\s*=\s*(.+)$", logical, re.IGNORECASE)
        if not m:
            continue
        for raw_target in m.group(1).split(","):
            target = raw_target.strip()
            if not target or target.startswith("@"):
                continue
            if target.lower() not in defined_sections:
                raise RuntimeError(f"Smoke check failed: CopyFiles target [{target}] missing from nv_dispi.inf!")

    str_keys = _parse_existing_string_keys(sections.get("strings", []))
    for tok in set(re.findall(r"%(NVIDIA_DEV\.[^%]+)%", active_text, re.IGNORECASE)):
        if tok.upper() not in str_keys:
            raise RuntimeError(f"Smoke check failed: %{tok}% missing from [Strings] in nv_dispi.inf!")

    # Verify every file in [SourceDisksFiles] exists in Display.Driver (allowing compressed .dl_/.ex_/.sy_)

    for sec_name, sec_lines in sections.items():
        if sec_name == "sourcedisksfiles" or sec_name.startswith("sourcedisksfiles."):
            for logical, _ in iter_logical_lines(sec_lines):
                if "=" in logical:
                    fn = logical.split("=", 1)[0].strip().strip('"').lower()
                    if fn and fn not in present_files:
                        raise RuntimeError(f"Smoke check failed: [{sec_name}] entry '{fn}' missing from Display.Driver!")


_REMOVED_STORE_NVCPL_PHASES = {
    "removecplinstalldata",
    "cplappxpackageinstall",
    "removeuserinstallednvcplappx",
    "checkifnvcpluipresent",
    "removestorecplappifnvcpluipresent",
}


def _find_suspicious_nvi_phases(dd_root, keep_telemetry=False):
    """Identify possibly renamed Store NVCPL DISM/AppX or NGX phases for pre-flight --audit triage."""
    hits = []
    for elem in dd_root.findall(".//phases//*"):
        tag_l = elem.tag.lower()
        if tag_l not in ("exe", "custom", "setpropertyif"):
            continue
        ph = elem.attrib.get("phase", "")
        if ph in ("removeStoreCPLApp", "deleteStoreAppRegKeys"):
            continue
        if elem.attrib.get("when", "").lower() == "uninstall":
            continue
        blob = " ".join(
            [ph.lower(), elem.attrib.get("action", "").lower(), elem.attrib.get("name", "").lower()]
            + [a.attrib.get("value", "").lower() for a in elem.findall("./arg")]
        )
        if any(tok in blob for tok in ("cplapp", "cplmsix", "removecpl", "nvcplui")) or (
            any(tok in blob for tok in ("add-appxpackage", "dism", "appx", "msix"))
            and any(ctx in blob for ctx in ("nvcpl", "controlpanel", "cpl"))
        ):
            hits.append(ph or tag_l)
        elif not keep_telemetry and ("ngxupdater" in blob or "ngxota" in blob):
            hits.append(ph or tag_l)
    return hits


def _verify_display_driver_nvi_invariants(dd_root, keep_telemetry):
    """Verify explicit structural invariants of patched DisplayDriver.nvi without speculative name panics."""
    if not keep_telemetry:
        if dd_root.find("./strings") is not None:
            dd_str_names = {s.attrib.get("name") for s in dd_root.findall("./strings//string")}
            for req_var in ("serviceHiveRegistryPath", "DisplayContainerServiceName"):
                if req_var not in dd_str_names:
                    raise RuntimeError(f"Smoke check failed: DisplayDriver.nvi missing ${{{{{req_var}}}}} needed by disableNvtoppsSSDBug!")

    for if_el in dd_root.findall(".//phases//if"):
        if str(if_el.attrib.get("filter", "")).lower().startswith("!is"):
            for sub in if_el.iter():
                if sub.attrib.get("phase") in ("removeStoreCPLApp", "deleteStoreAppRegKeys"):
                    raise RuntimeError(
                        f"Smoke check failed: Store cleanup phase '{sub.attrib.get('phase')}' still wrapped in {if_el.attrib.get('filter')}!"
                    )

    for elem in dd_root.findall(".//phases//*"):
        tag_l = elem.tag.lower()
        if tag_l not in ("exe", "custom", "setpropertyif"):
            continue
        ph = elem.attrib.get("phase", "")
        ph_l = ph.lower()
        act_l = elem.attrib.get("action", "").lower()
        if ph in ("removeStoreCPLApp", "deleteStoreAppRegKeys"):
            if elem.attrib.get("onError") != "ignore":
                raise RuntimeError(f"Smoke check failed: Store cleanup phase '{ph}' missing onError='ignore'!")
            continue
        if ph_l in _REMOVED_STORE_NVCPL_PHASES:
            raise RuntimeError(f"Smoke check failed: removed Store NVCPL phase still present: {ph}")
        if not keep_telemetry and (ph_l == "ngxupdater" or act_l == "invokengxupdater"):
            raise RuntimeError(f"Smoke check failed: NGXUpdater telemetry phase still present: {ph or act_l}")

    for str_el in dd_root.findall("./strings//string"):
        if str_el.attrib.get("name") == "cplStoreAppUninstallArg":
            low_val = str_el.attrib.get("value", "").lower()
            if "remove-appxprovisionedpackage" not in low_val or "remove-appxpackage" not in low_val or low_val.count("silentlycontinue") < 2 or "-erroraction stop" in low_val:
                raise RuntimeError("Smoke check failed: cplStoreAppUninstallArg missing safe -ErrorAction SilentlyContinue cleanup!")


def _verify_setup_cfg_manifests(cfg_root, unpack_dir, available_files=None):
    """Verify literal and variable-resolved <manifest><file> entries in setup.cfg exist."""
    for rel_norm in _resolve_setup_cfg_manifest_paths(cfg_root):
        if any(ch in rel_norm for ch in ("*", "?")):
            continue
        if available_files is not None:
            if rel_norm.lower() not in available_files:
                raise RuntimeError(f"Smoke check failed: missing '{rel_norm}' referenced by setup.cfg!")
        else:
            if not os.path.isfile(os.path.join(unpack_dir, rel_norm)):
                raise RuntimeError(f"Smoke check failed: missing '{rel_norm}' referenced by setup.cfg!")


def _verify_setup_cfg_invariants(cfg_root):
    """Verify every <package type='requires'> inside setup.cfg resolves to an active <sub-package>."""
    subpkg_elems = cfg_root.findall(".//sub-package")
    active_subpkgs = {sp.attrib.get("name") for sp in subpkg_elems if sp.attrib.get("name")}
    for sp in subpkg_elems:
        sp_name = sp.attrib.get("name", "<unknown>")
        for dep in sp.findall("./dependencies/package"):
            if dep.attrib.get("type") == "requires":
                req_pkg = dep.attrib.get("package", "")
                if req_pkg not in active_subpkgs:
                    raise RuntimeError(f"Smoke check failed: {sp_name} requires missing sub-package '{req_pkg}'!")


def _verify_nvi_arg_quotes(nvi_root, label):
    """Ensure <arg quote='...'> only uses NVI2-supported enum value ('none') or is omitted."""
    for arg_el in nvi_root.findall(".//exe/arg"):
        q = arg_el.attrib.get("quote")
        if q is not None and q != "none":
            raise RuntimeError(
                f"NVI schema error in {label}: unsupported <arg quote='{q}'/> (NVI2 PackageConfigParser only accepts 'none' or omitted)."
            )


def run_smoke_check(unpack_dir, signtool, keep_telemetry, slim=True, keep_oem_infs=False, keep_wsl=False):
    """Validate INF, catalog signature, dependency closure, and modified NVI manifests."""
    print("\n[6/8] Running pre-pack Smoke Check...")

    driver_dir = os.path.join(unpack_dir, "Display.Driver")
    inf_path = os.path.join(driver_dir, "nv_dispi.inf")
    inf_text, _ = read_inf_text(inf_path)
    _verify_inf_consistency(driver_dir, inf_text, slim, keep_oem_infs, keep_wsl)

    expected_cat = _resolve_catalog_filename(driver_dir)
    cat_candidates = [f for f in os.listdir(driver_dir) if f.lower() == expected_cat.lower()]
    if not cat_candidates:
        raise RuntimeError(f"Smoke check failed: {expected_cat} missing from Display.Driver!")
    cat_path = os.path.join(driver_dir, cat_candidates[0])
    res_cat = subprocess.run([signtool, "verify", "/pa", cat_path], capture_output=True, text=True)
    if res_cat.returncode != 0:
        raise RuntimeError(
            f"Smoke check failed: {cat_candidates[0]} signature invalid! "
            f"(If using custom --pfx, ensure matching .cer is installed in Root store.)\n{res_cat.stderr}"
        )

    cfg_root = _read_xml(os.path.join(unpack_dir, "setup.cfg"))
    _verify_setup_cfg_invariants(cfg_root)
    _verify_setup_cfg_manifests(cfg_root, unpack_dir)

    for pkg_dir, nvi_name in (
        ("FrankenDriver", "FrankenDriver.nvi"),
        ("Display.NVCPL", "NVCPL.nvi"),
        ("Display.Driver", "DisplayDriver.nvi"),
    ):
        nvi_path = os.path.join(unpack_dir, pkg_dir, nvi_name)
        if not os.path.isfile(nvi_path):
            raise RuntimeError(f"Smoke check failed: required NVI manifest missing: {pkg_dir}/{nvi_name}")
        nvi_root = _read_xml(nvi_path)
        _verify_nvi_arg_quotes(nvi_root, f"{pkg_dir}/{nvi_name}")
        if pkg_dir in ("FrankenDriver", "Display.NVCPL"):
            if (nvi_root.attrib.get("bare") or "").strip().lower() == "true":
                raise RuntimeError(f"Smoke check failed: local package {pkg_dir}/{nvi_name} must not set bare=\"true\"")
            for mf in nvi_root.findall(".//manifest/file"):
                fname = mf.attrib.get("name", "")
                if fname and not os.path.isfile(os.path.join(unpack_dir, pkg_dir, fname)):
                    raise RuntimeError(f"Smoke check failed: missing '{fname}' referenced by {pkg_dir}/{nvi_name}")
            if pkg_dir == "Display.NVCPL":
                helper_p = os.path.join(unpack_dir, pkg_dir, "install_helper.exe")
                if os.path.isfile(helper_p):
                    _assert_x64_pe(helper_p)
        else:
            for mf in nvi_root.findall(".//manifest/file"):
                fname = (mf.attrib.get("name", "") or "").replace("/", "\\").strip()
                if not fname or "${{" in fname:
                    continue
                if not os.path.isfile(os.path.join(unpack_dir, pkg_dir, fname)):
                    raise RuntimeError(f"Smoke check failed: missing '{fname}' referenced by {pkg_dir}/{nvi_name}")
            _verify_display_driver_nvi_invariants(nvi_root, keep_telemetry)

    print(f"[+] Smoke Check passed! Verified INF, {cat_candidates[0]}, setup.cfg, and modified NVI manifests.")


def _resolve_sfx_setup_args(install_log, no_install_log=False):
    """Build setup.exe CLI args for PackageLauncher ExecuteParameters, or None when disabled."""
    if no_install_log or not install_log:
        return None
    log_dir = str(install_log).strip().strip('"')
    if not log_dir:
        return None
    if any(ch.isspace() for ch in log_dir):
        sys.exit("[-] Error: --install-log path must not contain spaces.")
    return f"-log:{log_dir} -loglevel:6"


def _inject_sfx_setup_args(config_bytes, setup_args):
    """Configure PackageLauncher ExecuteFile/ExecuteParameters to pass extra CLI args to setup.exe."""
    cfg_text = config_bytes.decode("utf-8")
    nl = "\r\n" if "\r\n" in cfg_text else "\n"
    safe_args = " ".join(str(setup_args).replace('"', "").split())
    m_ef = re.search(r'(?ms)^ExecuteFile=".*?"\r?\n', cfg_text)
    m_ep = re.search(r'(?m)^ExecuteParameters=".*?"\r?\n', cfg_text)
    if m_ef and m_ep:
        cfg_text = re.sub(r'(?ms)^ExecuteFile=".*?"(\r?\n)', lambda m: f'ExecuteFile="setup.exe"{m.group(1)}', cfg_text, count=1)
        cfg_text = re.sub(r'(?m)^ExecuteParameters=".*?"(\r?\n)', lambda m: f'ExecuteParameters="{safe_args}"{m.group(1)}', cfg_text, count=1)
        return cfg_text.encode("utf-8")
    m_end = re.search(r"(?m)^;!@InstallEnd@!", cfg_text)
    if not m_end:
        raise RuntimeError("Could not inject setup_args into SFX config block (missing ;!@InstallEnd@!).")
    inject_block = f'ExecuteFile="setup.exe"{nl}ExecuteParameters="{safe_args}"{nl}'
    return (cfg_text[:m_end.start()] + inject_block + cfg_text[m_end.start():]).encode("utf-8")


def extract_clean_sfx_stub(orig_exe, setup_args=None):
    """Dynamically locate PackageLauncher PE end + SFX config block and clear PE security directory."""
    if pefile is None:
        raise RuntimeError("Install pefile (`pip install pefile`) to build monolithic SFX installer.")

    with open(orig_exe, "rb") as f:
        head = f.read(32 * 1024 * 1024)

    pe = pefile.PE(data=head, fast_load=True)
    try:
        if not pe.sections:
            raise RuntimeError("SFX PE stub has no sections!")
        pe_end = max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)
    finally:
        pe.close()

    idx_cfg = head.find(b";!@Install@!UTF-8!", pe_end)
    search_start = idx_cfg if idx_cfg != -1 else pe_end
    idx_7z = head.find(b"7z\xbc\xaf\x27\x1c", search_start)
    if idx_7z == -1:
        raise RuntimeError("Could not locate 7z payload signature in official NVIDIA installer!")

    pe_full = pefile.PE(data=head[:pe_end], fast_load=True)
    try:
        sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        pe_full.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx].VirtualAddress = 0
        pe_full.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx].Size = 0
        clean_pe = pe_full.write()
    finally:
        pe_full.close()

    config_part = head[pe_end:idx_7z]
    if setup_args:
        config_part = _inject_sfx_setup_args(config_part, setup_args)
    print(f"[*] Dynamic SFX stub: PE={pe_end} bytes, Config={len(config_part)} bytes")
    return clean_pe + config_part


def _collect_copyinf_targets(inf_text):
    """Return lowercase CopyINF targets referenced in an INF file."""
    targets = set()
    for logical, _ in iter_logical_lines(inf_text.splitlines()):
        m = re.match(r"^\s*CopyINF\s*=\s*(.+)$", logical, re.IGNORECASE)
        if m:
            for raw_inf in m.group(1).split(","):
                t = raw_inf.strip().strip('"').lower()
                if t:
                    targets.add(t)
    return targets


def _find_official_installer(repo_dir):
    """Auto-locate an official NVIDIA installer executable in repo_dir or cwd (selecting newest version)."""
    candidates = []
    seen_paths = set()
    for d in (repo_dir, os.getcwd()):
        if not os.path.exists(d):
            continue
        for f in sorted(os.listdir(d)):
            low = f.lower()
            if not low.endswith(".exe"):
                continue
            if "frankendriver" in low or "install_helper" in low:
                continue
            if not any(tok in low for tok in ("desktop-win10-win11", "desktop-win", "whql", "dch")):
                continue
            full_p = os.path.abspath(os.path.join(d, f))
            if full_p.lower() not in seen_paths and os.path.isfile(full_p):
                seen_paths.add(full_p.lower())
                m_ver = re.search(r"(\d{3,4})\.(\d{2})", f)
                ver_key = (int(m_ver.group(1)), int(m_ver.group(2))) if m_ver else (0, 0)
                candidates.append((ver_key, full_p))

    if len(candidates) == 1:
        return candidates[0][1]
    if len(candidates) > 1:
        candidates.sort(key=lambda item: item[0], reverse=True)
        if candidates[0][0] == candidates[1][0]:
            names = ", ".join(os.path.basename(p) for _, p in candidates[:3])
            sys.exit(f"[-] Error: Multiple NVIDIA installers match the same version ({names}); pass --nvidia-exe explicitly.")
        print(f"[*] Multiple NVIDIA installers found; selected newest: {os.path.basename(candidates[0][1])}")
        return candidates[0][1]
    return None


def audit_nvidia_package(
    orig_exe,
    seven_zip,
    repo_dir,
    work_dir,
    slim=True,
    keep_oem_infs=False,
    keep_wsl=False,
    keep_telemetry=False,
    nvcpl_source=None,
    strict_profiles=False,
):
    """Fast pre-flight contract audit of an official NVIDIA installer without repacking or signing."""
    print("=" * 75)
    print(" OpenFrankenDriver - Pre-Flight NVIDIA Package Audit (--audit)")
    print("=" * 75)
    print(f"[*] Target Installer: {orig_exe}")
    print(f"[*] Mode: {'SLIM' if slim else 'FULL'}, keep_oem_infs={keep_oem_infs}, keep_wsl={keep_wsl}, keep_telemetry={keep_telemetry}")

    warnings = []
    errors = []

    # 1. SFX stub & local helper check
    try:
        extract_clean_sfx_stub(orig_exe)
    except Exception as exc:
        errors.append(f"SFX stub check failed: {exc}")

    prebuilt_helper = os.path.join(repo_dir, "src", "install_helper.exe")
    if os.path.isfile(prebuilt_helper):
        try:
            _assert_x64_pe(prebuilt_helper)
        except Exception as exc:
            errors.append(f"Prebuilt src/install_helper.exe check failed: {exc}")
    else:
        warnings.append("Prebuilt src/install_helper.exe not found (build will compile via src/build_helper.bat).")

    # 2. Inventory via 7z l
    listing = subprocess.check_output([seven_zip, "l", orig_exe], text=True, errors="ignore")
    total_files = 0
    total_bytes = 0
    oem_infs = []
    root_oem_inf_names = set()
    sibling_inf_names = set()
    wsl_files = []
    unknown_compressed = []
    nvcpl_entries = []
    dd_all_names = set()
    all_archive_files = set()

    for line in listing.splitlines():
        m = re.match(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+([.A-Z]+)\s+(\d+)\s+(?:\d+\s+)?(.+)$", line)
        if not m:
            continue
        attr, sz_s, path = m.groups()
        if "D" in attr:
            continue
        sz = int(sz_s)
        norm = path.replace("/", "\\")
        total_files += 1
        total_bytes += sz
        low = norm.lower()
        all_archive_files.add(low)
        if low.startswith("display.driver\\"):
            fname = norm.split("\\")[-1]
            fname_low = fname.lower()
            is_root_oem_inf = fname_low.endswith(".inf") and fname_low != "nv_dispi.inf" and "\\" not in norm[len("display.driver\\"):]
            if is_root_oem_inf:
                oem_infs.append(fname)
                root_oem_inf_names.add(fname_low)
            if is_wsl_filename(fname):
                wsl_files.append((fname, sz))
                if keep_wsl:
                    _add_compressed_aliases(dd_all_names, fname_low)
            elif low.startswith("display.driver\\nvcpl\\"):
                nvcpl_entries.append(fname)
            elif not is_root_oem_inf:
                _add_compressed_aliases(dd_all_names, fname_low)
            if (
                not low.startswith("display.driver\\nvcpl\\")
                and (keep_wsl or not is_wsl_filename(fname))
                and re.search(r"\.[a-z0-9]{2}_$", fname_low)
                and os.path.splitext(fname_low)[1] not in COMPRESSED_EXT_MAP
            ):
                unknown_compressed.append(norm)
        elif low.endswith(".inf") and "\\" in low:
            sibling_inf_names.add(low.split("\\")[-1])

    print(f"[*] Archive: {total_files} files, {total_bytes / (1024 * 1024):.1f} MB unpacked")
    print(f"[*] Display.Driver OEM INFs: {len(oem_infs)} ({'kept' if keep_oem_infs else 'to strip'})")
    print(f"[*] Display.Driver WSL2 binaries: {len(wsl_files)} ({sum(s for _, s in wsl_files) / (1024 * 1024):.1f} MB, {'kept' if keep_wsl else 'to strip'})")
    if unknown_compressed:
        errors.append(f"Unsupported compressed extensions in Display.Driver (not .dl_/.ex_/.sy_): {unknown_compressed}")

    # 3. Selective extraction of manifests, INF, NVCPL, nvxdapix, and NVI2
    audit_dir = os.path.join(work_dir, "audit_temp")
    if os.path.exists(audit_dir):
        shutil.rmtree(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    try:
        subprocess.run(
            [
                seven_zip, "x", orig_exe, f"-o{audit_dir}",
                "setup.cfg", "Display.Driver\\DisplayDriver.nvi",
                "Display.Driver\\nv_dispi.inf", "Display.Driver\\NVCPL\\*",
                "Display.Driver\\nvxdapix*", "NVI2\\*", "-y",
            ],
            check=True, stdout=subprocess.DEVNULL,
        )

        # 3a. Pre-patch inspection of setup.cfg & DisplayDriver.nvi
        cfg_path = os.path.join(audit_dir, "setup.cfg")
        cfg_root = _read_xml(cfg_path)
        pkg_ver = cfg_root.attrib.get("version", "<unknown>")
        print(f"[*] setup.cfg version: {pkg_ver}")
        subpkgs_raw = [sp.attrib.get("name", "") for sp in cfg_root.findall("./install/sub-package") if sp.attrib.get("name")]
        has_pres = any(
            el.attrib.get("name", "").lower().endswith("presentations.cfg")
            for el in cfg_root.findall(".//include")
        )
        print(f"[*] setup.cfg presentations.cfg include present: {has_pres}")

        dd_nvi_path = os.path.join(audit_dir, "Display.Driver", "DisplayDriver.nvi")
        dd_root_raw = _read_xml(dd_nvi_path)
        dd_phases_raw = sorted({
            el.attrib["phase"]
            for el in dd_root_raw.findall(".//phases//*")
            if el.tag.lower() in ("exe", "custom") and "phase" in el.attrib
        })
        if nvcpl_entries and not nvcpl_source and "cplAppxPackageInstall" not in dd_phases_raw:
            errors.append(
                f"Display.Driver\\NVCPL is present, but expected phase 'cplAppxPackageInstall' is missing "
                f"(possible NVIDIA rename; DisplayDriver.nvi phases: {dd_phases_raw})"
            )
        missing_expected = [exp for exp in ("removeCPLInstallData", "NGXUpdater") if exp not in dd_phases_raw]
        if missing_expected:
            warnings.append(
                f"Expected DisplayDriver.nvi phase(s) missing: {missing_expected} (actual <exe>/<custom> phases: {dd_phases_raw})"
            )

        # 3b. Check nvxdapix.dll for NVCPL deletion/suppression registry strings
        audit_dd = os.path.join(audit_dir, "Display.Driver")
        nvx_matches = [f for f in os.listdir(audit_dd) if f.lower().startswith("nvxdapix")]
        if not nvx_matches:
            warnings.append("nvxdapix binary not found in Display.Driver during --audit.")
        else:
            nvx_path = os.path.join(audit_dd, nvx_matches[0])
            nvx_read = nvx_path
            if nvx_matches[0].lower().endswith(".dl_"):
                nvx_read = os.path.join(audit_dd, "_nvxdapix_expanded.dll")
                subprocess.run(["expand", nvx_path, nvx_read], check=True, stdout=subprocess.DEVNULL)
            with open(nvx_read, "rb") as nf:
                nvx_bytes = nf.read()
            for marker in ("RemoveControlPanelClient", "EnableNvcplUIOnDCH"):
                if marker.encode("ascii") not in nvx_bytes and marker.encode("utf-16-le") not in nvx_bytes:
                    errors.append(f"nvxdapix missing expected marker string '{marker}' — Control Panel protection may need update!")
            print(f"[*] {nvx_matches[0]} NVCPL control-flag markers: OK")

        # 3c. Dry-run real INF & XML transformations on audit_dir (parity with production build)
        inf_path = os.path.join(audit_dd, "nv_dispi.inf")
        raw_inf_text, raw_inf_enc = read_inf_text(inf_path)
        print(f"[*] nv_dispi.inf encoding: {raw_inf_enc}")
        add_comp_names = []
        for logical, _ in iter_logical_lines(raw_inf_text.splitlines()):
            m_comp = re.match(r"^AddComponent\s*=\s*([^,;]+)", logical, re.I)
            if m_comp:
                add_comp_names.append(m_comp.group(1).strip())
        if add_comp_names:
            uniq_comps = sorted(set(add_comp_names))
            warnings.append(
                f"nv_dispi.inf contains AddComponent directive(s) {uniq_comps}; verify whether Store NVCPL SWC is referenced."
            )
        strip_ppc_and_nvpcf = slim and not keep_oem_infs
        try:
            inj_stats = inject(
                inf_path,
                db_path=os.path.join(repo_dir, "data", "devices.json"),
                strip_copyinf=("nvpcf.inf", "nvppc.inf") if strip_ppc_and_nvpcf else (),
                strip_wsl=not keep_wsl,
                strict_profiles=strict_profiles,
            )
            skipped_cnt = sum(len(v) for v in inj_stats["skipped_unresolved"].values())
            print(
                f"[*] devices.json coverage ({inj_stats['total_devices']} total): "
                f"direct={inj_stats['injected_direct']}, fallback={inj_stats['injected_fallback']}, "
                f"stock={inj_stats['skipped_stock']}, skipped={skipped_cnt}"
            )
            if inj_stats["skipped_unresolved"]:
                for tbl, items in inj_stats["skipped_unresolved"].items():
                    warnings.append(f"Unresolved devices.json entries in [{tbl}] ({len(items)}): {items}")
            if not inj_stats["startup_patched_secs"]:
                warnings.append("nv_dispi.inf has no Parameters\\Global\\Startup\\ section patched (nvxdapix INF layout may have changed).")

            patched_inf_text, _ = read_inf_text(inf_path)
            copyinf_targets = _collect_copyinf_targets(patched_inf_text)
            audit_known_files = set(dd_all_names)
            audit_known_files |= root_oem_inf_names if keep_oem_infs else (root_oem_inf_names & copyinf_targets)
            if not slim or keep_oem_infs:
                audit_known_files |= sibling_inf_names & copyinf_targets
            _verify_inf_consistency(
                audit_dd,
                patched_inf_text,
                slim=slim,
                keep_oem_infs=keep_oem_infs,
                keep_wsl=keep_wsl,
                known_driver_files=audit_known_files,
            )

            removed_subpkgs = _apply_and_verify_manifests(audit_dir, keep_telemetry=keep_telemetry, slim=slim, keep_oem_infs=keep_oem_infs)
            dd_patched_root = _read_xml(dd_nvi_path)
            suspicious_phases = _find_suspicious_nvi_phases(dd_patched_root, keep_telemetry=keep_telemetry)
            if suspicious_phases:
                errors.append(f"Unhandled DisplayDriver.nvi Store/NGX phase(s) detected: {suspicious_phases}")

            patched_cfg_root = _read_xml(cfg_path)
            kept_subpkgs = [sp.attrib.get("name", "") for sp in patched_cfg_root.findall("./install/sub-package") if sp.attrib.get("name")]
            print(f"[*] setup.cfg sub-packages kept: {kept_subpkgs}")
            if slim:
                stripped_list = sorted(set(subpkgs_raw) - set(kept_subpkgs))
                print(f"[*] setup.cfg sub-packages stripped ({len(stripped_list)}): {stripped_list}")

            sim_files = set(all_archive_files)
            if slim:
                exact_keep, pattern_keep = _collect_nvapp_keep_rules(audit_dir)
                non_nvi_skip = {
                    p.lower() for p in SLIM_NON_NVI_PATHS
                    if not (keep_oem_infs and p.lower() in ("ppc", "nvpcf"))
                }
                pres_skip = {"nvi2\\presentations.cfg", "nvi2\\presentations.dll", "nvi2\\progress.htm"}
                sim_files = {
                    rel for rel in sim_files
                    if rel not in pres_skip
                    and rel.split("\\", 1)[0] not in non_nvi_skip
                    and (
                        not rel.startswith("nvapp\\")
                        or (rel[6:].split("\\", 1)[0] in exact_keep)
                        or any(fnmatch.fnmatch(rel[6:].split("\\", 1)[0], pat) for pat in pattern_keep)
                    )
                }
            _verify_setup_cfg_manifests(patched_cfg_root, audit_dir, available_files=sim_files)
        except Exception as exc:
            errors.append(str(exc))

        # 3d. NVCPL extraction, template/version validation & PE imports dry-run
        nvcpl_out = os.path.join(audit_dir, "_nvcpl_check")
        os.makedirs(nvcpl_out, exist_ok=True)
        try:
            driver_ver = _resolve_driver_version(orig_exe, audit_dir)
            cpl_ver = _extract_nvcpl_payload(
                os.path.join(audit_dd, "NVCPL"),
                nvcpl_out,
                NVCPL_REQUIRED_FILES,
                custom_source=nvcpl_source,
            )
            nvcpl_tpl = _read_xml(os.path.join(repo_dir, "src", "NVCPL.nvi"))
            _verify_nvi_arg_quotes(nvcpl_tpl, "src/NVCPL.nvi")
            tpl_ver = next((s.attrib.get("value") for s in nvcpl_tpl.findall("./strings/string") if s.attrib.get("name") == "version"), None)
            effective_ver = _compute_nvcpl_nvi_version(cpl_ver or tpl_ver, driver_ver)
            cert_ver = _compute_cert_nvi_version(driver_ver)
            fd_tpl = _read_xml(os.path.join(repo_dir, "src", "FrankenDriver.nvi"))
            _verify_nvi_arg_quotes(fd_tpl, "src/FrankenDriver.nvi")
            print(f"[*] Display.NVCPL version: {cpl_ver or tpl_ver} -> NVI {effective_ver}; FrankenDriverCert: {cert_ver} (source files: {nvcpl_entries})")
            patched_cfg_root = _read_xml(cfg_path)
            _verify_nvcpl_pe_imports(nvcpl_out, allow_msvcrt=_has_msvcrt_subpackage(patched_cfg_root))
            print("[*] Display.NVCPL PE import check: OK")
        except Exception as exc:
            errors.append(f"Display.NVCPL audit failed: {exc}")
    finally:
        shutil.rmtree(audit_dir, ignore_errors=True)

    print("-" * 75)
    for w in warnings:
        print(f"[!] WARNING: {w}")
    for e in errors:
        print(f"[-] ERROR: {e}")

    if errors:
        sys.exit(f"\n[AUDIT FAILED] {len(errors)} error(s), {len(warnings)} warning(s).")
    print(f"[AUDIT PASSED] Ready to build! ({len(warnings)} warning(s))")


def main():
    parser = argparse.ArgumentParser(description="OpenFrankenDriver Automated Build System")
    parser.add_argument("--nvidia-exe", help="Path to official NVIDIA driver installer executable")
    parser.add_argument("--output", help="Path for the generated OpenFrankenDriver installer executable")
    parser.add_argument("--work-dir", help="Temporary working directory for build artifacts")
    parser.add_argument("--pfx", help="Path to code signing .pfx file")
    parser.add_argument("--cer", help="Path to public .cer certificate matching --pfx (auto-detected if omitted)")
    parser.add_argument("--pfx-pass", default="1234", help="Password for the .pfx certificate (default: 1234)")
    parser.add_argument("--seven-zip", help="Path to 7z.exe")
    parser.add_argument("--signtool", help="Path to signtool.exe")
    parser.add_argument("--makecat", help="Path to makecat.exe")
    parser.add_argument("--nvcpl-source", help="Fallback Win32 NVCPL directory or .appx/.msix/.bundle path")
    parser.add_argument("--keep-telemetry", action="store_true", help="Keep NVIDIA nvtopps telemetry plugin and NGXUpdater enabled")
    parser.add_argument("--full", action="store_true", help="Include NVIDIA App / Overlay / ShadowPlay / FrameViewSDK / presentations")
    parser.add_argument("--keep-oem-infs", action="store_true", help="Keep OEM/laptop .inf files instead of nv_dispi.inf only")
    parser.add_argument("--keep-wsl", action="store_true", help="Keep WSL2/Linux .so and ELF binaries in Display.Driver")
    parser.add_argument("--rebuild-helper", action="store_true", help="Force recompiling src/install_helper.c via src/build_helper.bat")
    parser.add_argument("--fast", action="store_true", help="Fast 7z packing (-mx=1 -ms=on) for quick local VM/VHD test builds")
    parser.add_argument("--install-log", nargs="?", const=r"C:\OpenFrankenDriver_Log", default=r"C:\OpenFrankenDriver_Log", help="Directory for setup.exe -log:<dir> -loglevel:6 in SFX stub (default: C:\\OpenFrankenDriver_Log)")
    parser.add_argument("--no-install-log", action="store_true", help="Disable automatic -log:<dir> -loglevel:6 diagnostic logging in SFX stub")
    parser.add_argument("--strict-profiles", action="store_true", help="Fail if any profile in data/devices.json cannot be resolved in nv_dispi.inf")
    parser.add_argument("--audit", action="store_true", help="Fast pre-flight audit of an NVIDIA installer without repacking or signing")
    args = parser.parse_args()

    slim = not args.full
    keep_oem_infs = args.keep_oem_infs
    keep_wsl = args.keep_wsl
    if keep_oem_infs and not keep_wsl:
        print("[*] --keep-oem-infs enabled: keeping WSL2 files so unmodified OEM INFs stay valid.")
        keep_wsl = True
    if keep_oem_infs and slim:
        print("[!] Note: --keep-oem-infs in slim profile preserves PPC/NVPCF and WSL2 so unmodified OEM INFs stay valid (OEM INFs are not patched with RM1457588).")

    repo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    seven_zip = args.seven_zip or find_tool("7z.exe", [r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"])
    if not seven_zip:
        sys.exit("[-] Error: 7z.exe not found. Please install 7-Zip or pass --seven-zip.")

    orig_exe = args.nvidia_exe or _find_official_installer(repo_dir)
    if not orig_exe or not os.path.isfile(orig_exe):
        sys.exit("[-] Error: Official NVIDIA installer .exe not found. Pass --nvidia-exe.")

    work_dir = args.work_dir or os.path.join(repo_dir, "build_temp")
    os.makedirs(work_dir, exist_ok=True)

    if args.audit:
        audit_nvidia_package(
            orig_exe,
            seven_zip,
            repo_dir,
            work_dir,
            slim=slim,
            keep_oem_infs=keep_oem_infs,
            keep_wsl=keep_wsl,
            keep_telemetry=args.keep_telemetry,
            nvcpl_source=args.nvcpl_source,
            strict_profiles=args.strict_profiles,
        )
        return

    if pefile is None:
        sys.exit("[-] Error: pefile Python package is required (`pip install pefile`).")

    signtool = args.signtool or find_sdk_tool("signtool.exe")
    if not signtool:
        sys.exit("[-] Error: signtool.exe not found. Install Windows SDK or pass --signtool.")

    makecat = args.makecat or find_sdk_tool("makecat.exe")
    if not makecat:
        sys.exit("[-] Error: makecat.exe not found. Install Windows SDK or pass --makecat.")

    print("=" * 75)
    print(" OpenFrankenDriver - Open-Source GPU Driver Master Builder")
    print("=" * 75)
    print(f"[*] Original NVIDIA Installer: {orig_exe}")
    print(f"[*] Profile: {'FULL (with NVIDIA App)' if args.full else 'SLIM (default, NVIDIA App/Telemetry stripped)'}")
    print(f"[*] INF Scope: {'All OEM INFs (--keep-oem-infs)' if keep_oem_infs else 'Desktop/Mutant only (nv_dispi.inf)'}")
    print(f"[*] WSL2 Binaries: {'Kept (--keep-wsl)' if keep_wsl else 'Stripped'}")

    pfx_path, cer_path = resolve_signing_certs(args, repo_dir)
    verify_cer_in_root_store(cer_path)

    unpack_dir = os.path.join(work_dir, "driver_unpacked")

    print(f"\n[1/8] Extracting official NVIDIA installer to: {unpack_dir}")
    if os.path.exists(unpack_dir):
        shutil.rmtree(unpack_dir)
    os.makedirs(unpack_dir, exist_ok=True)
    subprocess.run([seven_zip, "x", orig_exe, f"-o{unpack_dir}", "-y"], check=True)

    print("\n[2/8] Patching nv_dispi.inf and trimming Display.Driver bloat...")
    target_inf = os.path.join(unpack_dir, "Display.Driver", "nv_dispi.inf")
    strip_ppc_and_nvpcf = slim and not keep_oem_infs
    inject(
        target_inf,
        strip_copyinf=("nvpcf.inf", "nvppc.inf") if strip_ppc_and_nvpcf else (),
        strip_wsl=not keep_wsl,
        strict_profiles=args.strict_profiles,
    )
    preserve_infs = _collect_copyinf_targets(read_inf_text(target_inf)[0])
    strip_display_driver_bloat(unpack_dir, keep_oem_infs, keep_wsl, preserve_infs=preserve_infs)

    print("\n[3/8] Updating DisplayDriver.nvi + setup.cfg...")
    removed_subpkgs = _apply_and_verify_manifests(
        unpack_dir,
        keep_telemetry=args.keep_telemetry,
        slim=slim,
        keep_oem_infs=keep_oem_infs,
    )
    if slim:
        apply_slim_trim(unpack_dir, removed_subpackages=removed_subpkgs, keep_oem_infs=keep_oem_infs)

    print("\n[4/8] Integrating custom subpackages (FrankenDriverCert + Display.NVCPL)...")
    ver_str = _resolve_driver_version(orig_exe, unpack_dir)
    integrate_custom_subpackages(
        unpack_dir,
        repo_dir,
        cer_path,
        signtool=signtool,
        pfx_path=pfx_path,
        pfx_pass=args.pfx_pass,
        driver_version=ver_str,
        rebuild_helper=args.rebuild_helper,
        nvcpl_source=args.nvcpl_source,
    )

    print("\n[5/8] Generating and signing security catalog (nv_disp.cat)...")
    generate_security_catalog(unpack_dir, makecat, signtool, pfx_path, args.pfx_pass)

    run_smoke_check(unpack_dir, signtool, args.keep_telemetry, slim=slim, keep_oem_infs=keep_oem_infs, keep_wsl=keep_wsl)

    pack_flags = ["-m0=LZMA2:d24", "-mf=off", "-mx=1", "-ms=on", "-mmt=16"] if args.fast else ["-m0=LZMA2:d24", "-mf=off", "-mx=4", "-ms=on", "-mmt=16"]
    print(f"\n[7/8] Building monolithic self-extracting archive ({'-mx=1 -ms=on fast' if args.fast else '-mx=4 -ms=on, d24'})...")
    setup_args = _resolve_sfx_setup_args(args.install_log, no_install_log=args.no_install_log)
    if setup_args:
        print(f"[*] Embedding setup.exe diagnostic logging in SFX: {setup_args}")
    clean_stub = extract_clean_sfx_stub(orig_exe, setup_args=setup_args)
    archive_7z = os.path.join(work_dir, "payload.7z")
    if os.path.exists(archive_7z):
        os.remove(archive_7z)
    subprocess.run(
        [seven_zip, "a", archive_7z, os.path.join(unpack_dir, "*"), *pack_flags],
        check=True,
    )

    suffix = "_Full_WHQL.exe" if args.full else "_WHQL.exe"
    out_exe = args.output or os.path.join(repo_dir, f"OpenFrankenDriver_{ver_str}{suffix}")

    temp_exe = os.path.join(work_dir, "unsigned.exe")
    with open(temp_exe, "wb") as f_out:
        f_out.write(clean_stub)
        with open(archive_7z, "rb") as f_in:
            while chunk := f_in.read(16 * 1024 * 1024):
                f_out.write(chunk)

    print("\n[8/8] Signing and verifying final monolithic installer...")
    sign_file(signtool, pfx_path, args.pfx_pass, temp_exe)
    subprocess.run([signtool, "verify", "/pa", temp_exe], check=True)
    subprocess.run([seven_zip, "t", temp_exe], check=True, stdout=subprocess.DEVNULL)

    out_dir = os.path.dirname(os.path.abspath(out_exe))
    os.makedirs(out_dir, exist_ok=True)
    staged_out = os.path.join(out_dir, f".{os.path.basename(out_exe)}.tmp")
    if os.path.exists(staged_out):
        os.remove(staged_out)
    shutil.move(temp_exe, staged_out)
    os.replace(staged_out, out_exe)
    if os.path.exists(unpack_dir):
        shutil.rmtree(unpack_dir, ignore_errors=True)
    if os.path.exists(archive_7z):
        os.remove(archive_7z)

    print("=" * 75)
    print(f"[SUCCESS] Monolithic OpenFrankenDriver ready at:\n--> {out_exe}")
    print("=" * 75)


if __name__ == "__main__":
    main()
