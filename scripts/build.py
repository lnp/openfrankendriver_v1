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
import glob
import hashlib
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
    _collect_rm_addreg_sections,
    _discover_model_tables,
    _is_rm1457588_enabled,
    _load_device_db,
    _parse_inf_sections,
    _parse_existing_string_keys,
    _parse_table_hwids,
    _resolve_profiles,
    is_wsl_filename,
    iter_logical_lines,
    read_inf_text,
    strip_inf_comment,
)


TIMESTAMP_URL = "http://timestamp.digicert.com"

SLIM_REMOVE_PATHS = [
    "App",
    "App.exe",
    "Overlay",
    "Overlay.exe",
    "ShadowPlay",
    "FrameViewSDK",
    "NvApp.MessageBus",
    "NvBackend",
    "NvCpl",
    "NvDLISR",
    "NvTelemetry",
    "NvContainer",
    "NvVAD",
    "PPC",
    "NVPCF",
]

SLIM_KEEP_NVAPP_ENTRIES = {
    "privacypolicy",
    "unified_eula",
    "eula",
    "upgradeconsent",
    "eula.txt",
}

SLIM_SUBPACKAGES = [
    "Display.NvApp",
    "NvContainer",
    "NvContainer.LocalSystem",
    "NvContainer.Session",
    "NvContainer.User",
    "NvPlugin.Watchdog",
    "VirtualAudio.Driver",
    "ShadowPlay",
    "FrameViewSdk",
    "Display.NvApp.MessageBus",
    "Display.NvApp.NvBackend",
    "Display.NvApp.NvCPL",
    "NvDLISR",
    "NvTelemetry",
]

KNOWN_SETUP_SUBPACKAGES = set(SLIM_SUBPACKAGES) | {
    "Display.Driver",
    "Display.NVWMI",
    "Display.PhysX",
    "HDAudio.Driver",
    "MSVCRuntime2017",
    "MSVCRuntime2019",
    "NVPCF",
}

KNOWN_DD_PHASES = {
    "CheckDanglingDeviceRemoval",
    "NGXUpdater",
    "SetRebootForWin8KFilter",
    "VulkanUninstall",
    "changeDisplayResolution",
    "checkDriverInterruptModeIssue",
    "checkIfCleanInstall",
    "checkIfFreshInstall",
    "checkRemoveOptimusFilters",
    "containerInstall",
    "cplAppxPackageInstall",
    "cplInstall",
    "decideIfSameDriver",
    "deleteDeprecatedContentProtectionDriverNameRegistry",
    "deleteGridSWLRegistryKey",
    "deleteMisc",
    "deleteRMEnablePhyRepeaterRegistryKeyConditionally",
    "deleteTrustedInsallerKey",
    "deregisterOSCTool",
    "getDriverStoreLocation",
    "getNGXDriverStoreLocation",
    "removeCPLInstallData",
    "removeOldARPEntry",
    "removeStoreCPLApp",
    "removeStoreCPLAppIfNvCplUiPresent",
    "removeUserInstalledNVCPLAppx",
    "removeUserInstalledNVCPLAppxOnUninstall",
    "runCacheCleanupTool",
    "updateCPLInstallPhaseApp",
}


def find_tool(name, default_candidates):
    """Locate a required Windows/build tool by candidate paths or PATH."""
    for candidate in default_candidates:
        if os.path.isfile(candidate):
            return candidate
    return shutil.which(name)


def resolve_signing_certs(args, repo_dir):
    """Locate .pfx/.cer signing certificates, auto-generating local cert if omitted."""
    pfx_path = args.pfx
    cer_path = None

    if not pfx_path:
        default_pfx = os.path.join(repo_dir, "certs", "OpenFrankenDriver.pfx")
        parent_pfx = os.path.join(os.path.dirname(repo_dir), "FrankenDriver_Local.pfx")
        if os.path.exists(parent_pfx):
            pfx_path = parent_pfx
            cer_path = os.path.join(os.path.dirname(repo_dir), "FrankenDriver_Local.cer")
        elif os.path.exists(default_pfx):
            pfx_path = default_pfx
            cer_path = os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer")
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
                    cer_path = os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer")

    if not pfx_path or not os.path.isfile(pfx_path):
        sys.exit("[-] Error: Code signing .pfx certificate not found. Pass --pfx.")

    if not cer_path or not os.path.isfile(cer_path):
        cand = os.path.splitext(pfx_path)[0] + ".cer"
        if os.path.isfile(cand):
            cer_path = cand
        elif os.path.isfile(os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer")):
            cer_path = os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer")
        elif os.path.isfile(os.path.join(os.path.dirname(repo_dir), "FrankenDriver_Local.cer")):
            cer_path = os.path.join(os.path.dirname(repo_dir), "FrankenDriver_Local.cer")
        else:
            sys.exit("[-] Error: Matching .cer certificate not found.")

    return pfx_path, cer_path


def compile_install_helper(repo_dir, out_dir, allow_prebuilt=False):
    """Compile src/install_helper.c using MSVC or 64-bit GCC; allow prebuilt fallback only when no compiler or opted in."""
    src_dir = os.path.join(repo_dir, "src")
    c_src = os.path.join(src_dir, "install_helper.c")
    prebuilt_exe = os.path.join(src_dir, "install_helper.exe")
    compiled_exe = os.path.join(out_dir, "install_helper.exe")
    compiler_attempted = False

    if os.path.isfile(c_src):
        # 1. Try Visual Studio vcvars64.bat + cl.exe
        vcvars_candidates = [
            r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
            r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
            r"C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
            r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
            r"C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat",
        ]
        vswhere = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
        if os.path.isfile(vswhere):
            res = subprocess.run(
                [vswhere, "-latest", "-products", "*", "-property", "installationPath"],
                capture_output=True, text=True
            )
            vs_path = res.stdout.strip()
            if vs_path:
                vcvars_candidates.insert(0, os.path.join(vs_path, "VC", "Auxiliary", "Build", "vcvars64.bat"))

        vcvars = next((p for p in vcvars_candidates if os.path.isfile(p)), None)
        cl_in_path = shutil.which("cl")

        if vcvars or cl_in_path:
            compiler_attempted = True
            obj_file = os.path.join(out_dir, "install_helper.obj")
            bat_file = os.path.join(out_dir, "_compile_helper.bat")
            cl_line = (
                f'cl /nologo /utf-8 /O2 /MT /GS- /Fo"{obj_file}" /Fe"{compiled_exe}" "{c_src}" '
                'shell32.lib ole32.lib advapi32.lib /link /SUBSYSTEM:WINDOWS\n'
            )
            with open(bat_file, "w", encoding="utf-8") as bf:
                bf.write("@echo off\r\nchcp 65001 >nul\r\n")
                if vcvars:
                    bf.write(f'call "{vcvars}" >nul\r\n')
                bf.write(cl_line)
            res = subprocess.run(["cmd", "/c", bat_file], capture_output=True, text=True)
            for tmp in (obj_file, bat_file):
                if os.path.exists(tmp):
                    os.remove(tmp)
            if res.returncode == 0 and os.path.isfile(compiled_exe):
                print("[+] Compiled fresh install_helper.exe from src/install_helper.c (MSVC).")
                return compiled_exe
            err_msg = (res.stdout + "\n" + res.stderr).strip()
            print(f"[!] MSVC compilation failed (rc={res.returncode}):\n{err_msg}")

        # 2. Try 64-bit MinGW gcc only (avoid 32-bit WOW6432Node redirection)
        gcc = shutil.which("gcc")
        if gcc:
            mach = subprocess.run([gcc, "-dumpmachine"], capture_output=True, text=True)
            if "x86_64" in mach.stdout.lower():
                compiler_attempted = True
                res = subprocess.run(
                    [gcc, "-O2", "-municode", "-mwindows", c_src, "-o", compiled_exe, "-lshell32", "-lole32", "-luuid", "-ladvapi32"],
                    capture_output=True, text=True
                )
                if res.returncode == 0 and os.path.isfile(compiled_exe):
                    print("[+] Compiled fresh install_helper.exe from src/install_helper.c (GCC x86_64).")
                    return compiled_exe
                err_msg = (res.stdout + "\n" + res.stderr).strip()
                print(f"[!] GCC compilation failed (rc={res.returncode}):\n{err_msg}")

    if compiler_attempted and not allow_prebuilt:
        raise RuntimeError(
            "install_helper.c compilation failed! Fix the C error or pass --allow-prebuilt-helper to use src/install_helper.exe."
        )

    if not os.path.isfile(prebuilt_exe):
        sys.exit("[-] Error: Prebuilt src/install_helper.exe not found and no compiler succeeded.")
    if os.path.isfile(c_src) and os.path.getmtime(c_src) > os.path.getmtime(prebuilt_exe):
        print("[!] WARNING: src/install_helper.c is newer than prebuilt src/install_helper.exe!")
    shutil.copy2(prebuilt_exe, compiled_exe)
    print("[*] Using prebuilt src/install_helper.exe.")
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


def strip_display_driver_bloat(unpack_dir, keep_oem_infs, keep_wsl):
    """Remove unused OEM/laptop INFs and/or WSL2 Linux binaries from Display.Driver and DisplayDriver.nvi."""
    driver_dir = os.path.join(unpack_dir, "Display.Driver")
    removed_files = []

    if not keep_oem_infs:
        oem_infs = [
            f for f in os.listdir(driver_dir)
            if f.lower().endswith(".inf") and f.lower() != "nv_dispi.inf"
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
        lambda el: el.tag.lower() == "exe" and el.attrib.get("phase") in ("cplAppxPackageInstall", "removeUserInstalledNVCPLAppx"),
    )
    phases_el = root.find("phases")
    if phases_el is not None:
        _remove_matching_children(
            phases_el,
            lambda el: el.tag.lower() == "if" and len(el) == 0,
        )
    if appx_files_removed or appx_phases_removed:
        print("[+] Removed Store AppX manifest entries, Dism.exe phase, and synchronous PowerShell cleanup")

    # 3. Telemetry & NGX OTA debloat
    if not keep_telemetry:
        ngx_removed = _remove_matching_children(
            root,
            lambda el: el.tag.lower() == "custom" and (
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


def generate_security_catalog(unpack_dir, makecat, signtool, pfx_path, pfx_pass):
    """Expand compressed payloads temporarily, build nv_disp.cat, and sign with RFC3161."""
    driver_dir = os.path.join(unpack_dir, "Display.Driver")
    cdf_path = os.path.join(driver_dir, "nv_disp.cdf")
    cat_path = os.path.join(driver_dir, "nv_disp.cat")

    # Temporarily expand .dl_ / .ex_ / .sy_ so makecat hashes uncompressed destination binaries
    # while keeping original compressed files intact for DisplayDriver.nvi's <manifest>.
    temp_expanded_files = []
    ext_map = {".dl_": ".dll", ".ex_": ".exe", ".sy_": ".sys"}
    try:
        for root, _, files in os.walk(driver_dir):
            for fname in files:
                low = fname.lower()
                suffix = os.path.splitext(low)[1]
                if suffix in ext_map:
                    comp_path = os.path.join(root, fname)
                    decomp_name = os.path.splitext(fname)[0] + ext_map[suffix]
                    decomp_path = os.path.join(root, decomp_name)
                    if not os.path.exists(decomp_path):
                        print(f"[*] Temporarily expanding for catalog hash: {fname} -> {decomp_name}")
                        subprocess.run(["expand", comp_path, decomp_path], check=True)
                        temp_expanded_files.append(decomp_path)

        raw_files = []
        for root, _, files in os.walk(driver_dir):
            for fname in files:
                if fname.lower() in ("nv_disp.cat", "nv_disp.cdf", "makecat.exe"):
                    continue
                rel = os.path.relpath(os.path.join(root, fname), driver_dir)
                raw_files.append((fname, rel))

        name_counts = Counter(fname.lower() for fname, _ in raw_files)
        used_tags = set()
        with open(cdf_path, "w", encoding="utf-8") as f_cdf:
            f_cdf.write("[CatalogHeader]\nName=nv_disp.cat\nResultDir=.\nCatalogVersion=2\nHashAlgorithms=SHA256\n\n[CatalogFiles]\n")
            for idx, (fname, relpath) in enumerate(sorted(raw_files, key=lambda x: x[1])):
                tag = f"F{idx:04d}_{fname}" if name_counts[fname.lower()] > 1 else fname
                while tag.lower() in used_tags:
                    tag = f"F{idx:04d}_{tag}"
                used_tags.add(tag.lower())
                f_cdf.write(f"<HASH>{tag}={relpath}\n")

        subprocess.run([makecat, "-v", "nv_disp.cdf"], cwd=driver_dir, check=True)
    finally:
        for tmp_f in temp_expanded_files:
            if os.path.exists(tmp_f):
                os.remove(tmp_f)
        if os.path.exists(cdf_path):
            os.remove(cdf_path)

    print("[*] Signing nv_disp.cat with RFC3161 DigiCert timestamp...")
    subprocess.run(
        [signtool, "sign", "/f", pfx_path, "/p", pfx_pass, "/fd", "SHA256", "/tr", TIMESTAMP_URL, "/td", "SHA256", cat_path],
        check=True,
    )


def _extract_nvcpl_payload(store_nvcpl_dir, nvcpl_pkg_dir, required_files):
    """Extract classic Win32 NVCPL files from .appx, .msix, .appxbundle, or .msixbundle and read version."""
    pkg_candidates = sorted(
        p for ext in ("*.appx", "*.msix", "*.appxbundle", "*.msixbundle")
        for p in glob.glob(os.path.join(store_nvcpl_dir, ext))
    )
    if not pkg_candidates:
        raise RuntimeError("No Control Panel .appx/.msix/.bundle found under Display.Driver/NVCPL/!")

    # Prefer packages matching NVIDIAControlPanel or containing nvcplui.exe (skip VCLibs etc.)
    pkg_candidates.sort(key=lambda p: (0 if "nvcpl" in os.path.basename(p).lower() or "controlpanel" in os.path.basename(p).lower() else 1, os.path.basename(p).lower()))

    def _try_extract_from_zip(zf):
        name_map = {n.lower(): n for n in zf.namelist()}
        if not all(req.lower() in name_map for req in required_files):
            return False, None
        for req in required_files:
            actual_name = name_map[req.lower()]
            dst_path = os.path.join(nvcpl_pkg_dir, req)
            with open(dst_path, "wb") as out_f:
                out_f.write(zf.read(actual_name))
            if not os.path.isfile(dst_path):
                raise RuntimeError(f"Failed to extract {req} from NVCPL package!")
        cpl_ver = None
        if "appxmanifest.xml" in name_map:
            man_root = ET.fromstring(zf.read(name_map["appxmanifest.xml"]).decode("utf-8-sig", errors="ignore"))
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
                    if n.lower().endswith((".appx", ".msix")) and "x86" not in n.lower() and "arm" not in n.lower()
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


def _verify_nvcpl_pe_imports(nvcpl_pkg_dir, driver_dir, known_driver_files=None):
    """Verify via pefile that extracted NVCPL binaries do not require missing non-system or *_app DLLs."""
    if not pefile:
        return
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    local_bins = {f.lower() for f in os.listdir(nvcpl_pkg_dir)}
    driver_bins = set(known_driver_files or ())
    ext_map = {".dl_": ".dll", ".ex_": ".exe", ".sy_": ".sys"}
    if os.path.isdir(driver_dir):
        for _, _, files in os.walk(driver_dir):
            for fname in files:
                low = fname.lower()
                driver_bins.add(low)
                stem, suf = os.path.splitext(low)
                if suf in ext_map:
                    driver_bins.add(stem + ext_map[suf])

    for fname in os.listdir(nvcpl_pkg_dir):
        if not fname.lower().endswith((".exe", ".dll")):
            continue
        pe = pefile.PE(os.path.join(nvcpl_pkg_dir, fname), fast_load=True)
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                dll = entry.dll.decode("ascii", errors="ignore").lower()
                if not dll:
                    continue
                if dll.endswith("_app.dll"):
                    raise RuntimeError(f"Display.NVCPL PE import check failed: {fname} imports UWP-only DLL '{dll}'!")
                if dll in local_bins or dll in driver_bins:
                    continue
                if dll.startswith(("api-ms-win-", "ext-ms-win-", "vcruntime", "msvcp", "ucrtbase")):
                    continue
                if os.path.isfile(os.path.join(sys32, dll)):
                    continue
                raise RuntimeError(f"Display.NVCPL PE import check failed: {fname} imports missing DLL '{dll}'!")
        finally:
            pe.close()


def integrate_custom_subpackages(
    unpack_dir,
    repo_dir,
    cer_path,
    signtool=None,
    pfx_path=None,
    pfx_pass="1234",
    allow_prebuilt=False,
):
    """Add FrankenDriverCert (cert-hash versioned) and standalone signed Win32 Display.NVCPL subpackages."""
    franken_pkg_dir = os.path.join(unpack_dir, "FrankenDriver")
    os.makedirs(franken_pkg_dir, exist_ok=True)
    dst_cer = os.path.join(franken_pkg_dir, "FrankenDriver.cer")
    shutil.copy2(cer_path, dst_cer)
    franken_nvi_dst = os.path.join(franken_pkg_dir, "FrankenDriver.nvi")
    shutil.copy2(os.path.join(repo_dir, "src", "FrankenDriver.nvi"), franken_nvi_dst)

    with open(dst_cer, "rb") as cf:
        cer_digest = hashlib.sha256(cf.read()).digest()
    v1, v2, v3 = struct.unpack_from(">HHH", cer_digest, 0)
    cert_ver = f"2026.{v1}.{v2}.{v3}"
    franken_root = _read_xml(franken_nvi_dst)
    for st in franken_root.findall("./strings/string"):
        if st.attrib.get("name") == "version":
            st.set("value", cert_ver)
            break
    _write_xml(franken_root, franken_nvi_dst)

    nvcpl_pkg_dir = os.path.join(unpack_dir, "Display.NVCPL")
    os.makedirs(nvcpl_pkg_dir, exist_ok=True)

    store_nvcpl_dir = os.path.join(unpack_dir, "Display.Driver", "NVCPL")
    cpl_files = ["nvcplui.exe", "nvcpluir.dll", "nvImage.dll", "NvGpuUtilization.exe", "EULA.txt"]
    cpl_version = _extract_nvcpl_payload(store_nvcpl_dir, nvcpl_pkg_dir, cpl_files)

    helper_exe = compile_install_helper(repo_dir, nvcpl_pkg_dir, allow_prebuilt=allow_prebuilt)
    if signtool and pfx_path:
        subprocess.run(
            [signtool, "sign", "/f", pfx_path, "/p", pfx_pass, "/fd", "SHA256", "/tr", TIMESTAMP_URL, "/td", "SHA256", helper_exe],
            check=True,
        )
    _verify_nvcpl_pe_imports(nvcpl_pkg_dir, os.path.join(unpack_dir, "Display.Driver"))

    # Delete redundant Store AppX payload now that Win32 NVCPL files are extracted
    if os.path.isdir(store_nvcpl_dir):
        shutil.rmtree(store_nvcpl_dir)
        print("[+] Removed redundant Display.Driver/NVCPL Store AppX folder.")

    nvcpl_nvi_src = os.path.join(repo_dir, "src", "NVCPL.nvi")
    if not os.path.isfile(nvcpl_nvi_src):
        raise RuntimeError(f"Missing {nvcpl_nvi_src}")
    nvcpl_nvi_dst = os.path.join(nvcpl_pkg_dir, "NVCPL.nvi")
    shutil.copy2(nvcpl_nvi_src, nvcpl_nvi_dst)
    if cpl_version:
        nvcpl_root = _read_xml(nvcpl_nvi_dst)
        for st in nvcpl_root.findall("./strings/string"):
            if st.attrib.get("name") == "version":
                st.set("value", cpl_version)
                break
        _write_xml(nvcpl_root, nvcpl_nvi_dst)
        print(f"[+] Synced Display.NVCPL version from AppxManifest: {cpl_version}")


def apply_slim_trim(unpack_dir):
    """Strip NVIDIA App / CEF / telemetry bloat while preserving EULA/PrivacyPolicy for setup.cfg."""
    removed = 0
    for rel in SLIM_REMOVE_PATHS:
        target = os.path.join(unpack_dir, rel)
        if os.path.isdir(target):
            shutil.rmtree(target)
            removed += 1
        elif os.path.isfile(target):
            os.remove(target)
            removed += 1

    nvapp_dir = os.path.join(unpack_dir, "NvApp")
    if os.path.isdir(nvapp_dir):
        for entry in os.listdir(nvapp_dir):
            low = entry.lower()
            keep = (low in SLIM_KEEP_NVAPP_ENTRIES) or low.startswith("functionalconsent_")
            if not keep:
                p = os.path.join(nvapp_dir, entry)
                if os.path.isdir(p):
                    shutil.rmtree(p)
                else:
                    os.remove(p)
    print(f"[+] --slim trim complete ({removed} bloat packages removed; EULA/PrivacyPolicy preserved).")


def _is_nvapp_subpackage(sp_elem):
    """Return True if <sub-package> is flagged with IsNvAppComponent=true in setup.cfg."""
    for b in sp_elem.findall("./properties/bool"):
        if b.attrib.get("name") == "IsNvAppComponent" and b.attrib.get("value", "").lower() == "true":
            return True
    return False


def update_setup_cfg(unpack_dir, slim, disable_presentations=True):
    """Configure setup.cfg subpackages, dependencies, and offline presentation fallback via XML DOM."""
    cfg_path = os.path.join(unpack_dir, "setup.cfg")
    root = _read_xml(cfg_path)
    install_el = root.find("install")
    if install_el is None:
        raise RuntimeError("Missing <install> element in setup.cfg!")

    removed_pkgs = set()
    if slim:
        slim_set = set(SLIM_SUBPACKAGES) | {"NVPCF", "PPC", "Display.PPC"}
        auto_detected = []
        for sp in list(install_el.findall("sub-package")):
            name = sp.attrib.get("name", "")
            is_nvapp = _is_nvapp_subpackage(sp)
            if name in slim_set or is_nvapp:
                if is_nvapp and name not in slim_set:
                    auto_detected.append(name)
                install_el.remove(sp)
                if name:
                    removed_pkgs.add(name)
        if auto_detected:
            print(f"[+] Auto-detected extra IsNvAppComponent bloat subpackages: {auto_detected}")

        # Clean non-critical dangling dependencies referencing stripped bloat subpackages; preserve 'requires' for smoke check
        for sp in install_el.findall("sub-package"):
            deps = sp.find("dependencies")
            if deps is not None:
                for pkg_dep in list(deps.findall("package")):
                    if pkg_dep.attrib.get("package") in removed_pkgs and pkg_dep.attrib.get("type") != "requires":
                        deps.remove(pkg_dep)

    if disable_presentations:
        inc_removed = _remove_matching_children(
            root,
            lambda el: el.tag.lower() == "include" and el.attrib.get("name", "").lower().endswith("presentations.cfg"),
        )
        _remove_nvi_manifest_files(root, ["presentations.cfg", "presentations.dll", "progress.htm"])
        if inc_removed:
            for fname in ("presentations.cfg", "presentations.dll", "progress.htm"):
                p = os.path.join(unpack_dir, "NVI2", fname)
                if os.path.isfile(p):
                    os.remove(p)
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
        install_el.insert(dd_idx, ET.Element("sub-package", {"name": "FrankenDriverCert", "disposition": "default", "hidden": "true"}))

    deps_el = dd_elem.find("dependencies")
    if deps_el is None:
        deps_el = ET.SubElement(dd_elem, "dependencies")
    if not any(d.attrib.get("package") == "FrankenDriverCert" for d in deps_el.findall("package")):
        ET.SubElement(deps_el, "package", {"package": "FrankenDriverCert", "type": "after"})

    _write_xml(root, cfg_path)


def _resolve_manifest_glob(base_dir, pattern):
    """Expand NVI2 manifest entries; require concrete files and allow optional wildcard globs."""
    expanded = pattern.replace("${{LocaleName}}", "en-US").replace("${{InstallerDllDirectory}}", "NVI2").replace("${{ResourcesDirectory}}", "NVI2")
    if "${{" in expanded:
        return True  # Runtime-evaluated variable (outside unpack_dir, e.g. SystemDirectory)
    if "*" in expanded or "?" in expanded:
        return True  # NVI2 wildcard manifest entries (e.g. NVI2/*.jpg) are optional globs
    full_pat = os.path.normpath(os.path.join(base_dir, expanded))
    return os.path.isfile(full_pat)


def _collect_active_manifest_files(elem, inactive_filters):
    """Recursively collect <file name=...> elements respecting <if>/<else> NVI2 filter branches."""
    files = []
    for child in elem:
        tag = child.tag.lower()
        if tag == "file" and "name" in child.attrib:
            files.append(child.attrib["name"])
        elif tag == "if":
            flt = child.attrib.get("filter", "")
            else_elem = child.find("else")
            if flt in inactive_filters:
                if else_elem is not None:
                    files.extend(_collect_active_manifest_files(else_elem, inactive_filters))
            else:
                for sub in child:
                    if sub.tag.lower() != "else":
                        if sub.tag.lower() == "file" and "name" in sub.attrib:
                            files.append(sub.attrib["name"])
                        else:
                            files.extend(_collect_active_manifest_files(sub, inactive_filters))
        elif tag != "else":
            files.extend(_collect_active_manifest_files(child, inactive_filters))
    return files


def _verify_inf_consistency(driver_dir, inf_text, slim, keep_oem_infs, keep_wsl):
    """Verify INF integrity, CopyFiles targets, Strings coverage, and OEM/WSL2/PPC trimming invariants."""
    raw_lines = inf_text.splitlines()
    active_lines = [strip_inf_comment(l).strip() for l in raw_lines]
    active_lines = [l for l in active_lines if l]
    active_text = "\n".join(active_lines)

    if not any(_is_rm1457588_enabled(l) for l in active_lines):
        raise RuntimeError("Smoke check failed: HKR,,RM1457588,...,1 missing or disabled in nv_dispi.inf!")

    if not keep_oem_infs:
        leftover_infs = [
            f for f in os.listdir(driver_dir)
            if f.lower().endswith(".inf") and f.lower() != "nv_dispi.inf"
        ]
        if leftover_infs:
            raise RuntimeError(f"Smoke check failed: OEM INFs still present: {leftover_infs[:5]}")

    if not keep_wsl:
        for root, _, files in os.walk(driver_dir):
            for fname in files:
                if is_wsl_filename(fname):
                    raise RuntimeError(f"Smoke check failed: WSL2 binary still present: {fname}")
        if "nv_libcuda_copyfiles" in active_text.lower() or "usermodedrivernamewsl" in active_text.lower():
            raise RuntimeError("Smoke check failed: WSL2 sections/directives still present in nv_dispi.inf!")

    sections = _parse_inf_sections(raw_lines)
    if slim:
        for logical, _ in iter_logical_lines(raw_lines):
            if re.match(r"^\s*CopyINF\s*=", logical, re.IGNORECASE):
                low_l = logical.lower()
                if "nvpcf.inf" in low_l or "nvppc.inf" in low_l:
                    raise RuntimeError(f"Smoke check failed: nvpcf.inf/nvppc.inf CopyINF still present in slim mode: {logical}")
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
    ext_comp = {"dll": "dl_", "exe": "ex_", "sys": "sy_"}
    present_files = set()
    for root_d, _, files_d in os.walk(driver_dir):
        for fn in files_d:
            low = fn.lower()
            present_files.add(low)
            for orig_ext, comp_ext in ext_comp.items():
                if low.endswith("." + comp_ext):
                    present_files.add(low[:-3] + orig_ext)

    for sec_name, sec_lines in sections.items():
        if sec_name == "sourcedisksfiles" or sec_name.startswith("sourcedisksfiles."):
            for logical, _ in iter_logical_lines(sec_lines):
                if "=" in logical:
                    fn = logical.split("=", 1)[0].strip().strip('"').lower()
                    if fn and fn not in present_files:
                        raise RuntimeError(f"Smoke check failed: [{sec_name}] entry '{fn}' missing from Display.Driver!")


def run_smoke_check(unpack_dir, signtool, keep_telemetry, slim=True, keep_oem_infs=False, keep_wsl=False):
    """Validate manifests, INF integrity, dependency closure, NV_DISP.CAT signature, and NVI patch invariants."""
    print("\n[6/8] Running pre-pack Smoke Check...")

    # 1. Verify INF integrity, CopyFiles targets, Strings coverage, and SourceDisksFiles
    driver_dir = os.path.join(unpack_dir, "Display.Driver")
    inf_path = os.path.join(driver_dir, "nv_dispi.inf")
    inf_text, _ = read_inf_text(inf_path)
    _verify_inf_consistency(driver_dir, inf_text, slim, keep_oem_infs, keep_wsl)

    # 2. Verify nv_disp.cat signature (case-insensitive match)
    cat_candidates = [f for f in os.listdir(driver_dir) if f.lower() == "nv_disp.cat"]
    if not cat_candidates:
        raise RuntimeError("Smoke check failed: nv_disp.cat missing from Display.Driver!")
    cat_path = os.path.join(driver_dir, cat_candidates[0])
    res_cat = subprocess.run([signtool, "verify", "/pa", cat_path], capture_output=True, text=True)
    if res_cat.returncode != 0:
        raise RuntimeError(f"Smoke check failed: {cat_candidates[0]} signature invalid!\n{res_cat.stderr}")

    # 3. Verify setup.cfg root <manifest>, custom subpackages, and hard dependency closure
    cfg_path = os.path.join(unpack_dir, "setup.cfg")
    cfg_root = _read_xml(cfg_path)

    cfg_vars = {
        s.attrib["name"]: s.attrib["value"]
        for s in cfg_root.findall("./strings//string")
        if "name" in s.attrib and "value" in s.attrib
    }

    inactive_filters = {"x86", "!amd64", "ARM64Platform", "ARM64", "ARMPackage", "PackageTypeARM64", "xp", "minVista", "VistaAndWin7", "minWin8"}

    root_manifest = cfg_root.find("manifest")
    if root_manifest is not None:
        for fname in _collect_active_manifest_files(root_manifest, inactive_filters):
            resolved = fname
            for _ in range(3):
                for k, v in cfg_vars.items():
                    resolved = resolved.replace(f"${{{{{k}}}}}", v)
            if not _resolve_manifest_glob(unpack_dir, resolved):
                raise RuntimeError(f"Smoke check failed: root setup.cfg manifest file missing: {resolved}")

    # 4. Verify custom subpackages, dependency closure, & all active subpackage .nvi <manifest> entries
    subpkg_elems = cfg_root.findall(".//sub-package")
    active_subpkgs = {sp.attrib.get("name") for sp in subpkg_elems if sp.attrib.get("name")}
    for required_pkg in ("FrankenDriverCert", "Display.NVCPL", "Display.Driver"):
        if required_pkg not in active_subpkgs:
            raise RuntimeError(f"Smoke check failed: required sub-package '{required_pkg}' missing from setup.cfg!")

    dd_sp = next(sp for sp in subpkg_elems if sp.attrib.get("name") == "Display.Driver")
    if not any(d.attrib.get("package") == "FrankenDriverCert" for d in dd_sp.findall("./dependencies/package")):
        raise RuntimeError("Smoke check failed: Display.Driver missing FrankenDriverCert dependency in setup.cfg!")

    for rel_nvi in (
        os.path.join("FrankenDriver", "FrankenDriver.nvi"),
        os.path.join("Display.NVCPL", "NVCPL.nvi"),
        os.path.join("Display.Driver", "DisplayDriver.nvi"),
    ):
        if not os.path.isfile(os.path.join(unpack_dir, rel_nvi)):
            raise RuntimeError(f"Smoke check failed: required NVI manifest missing: {rel_nvi}")

    for sp in subpkg_elems:
        sp_name = sp.attrib.get("name", "<unknown>")
        for dep in sp.findall("./dependencies/package"):
            if dep.attrib.get("type") == "requires":
                req_pkg = dep.attrib.get("package", "")
                if req_pkg not in active_subpkgs:
                    raise RuntimeError(f"Smoke check failed: {sp_name} requires missing sub-package '{req_pkg}'!")

    checked_nvis = 0
    for root, _, files in os.walk(unpack_dir):
        for fname in files:
            if not fname.lower().endswith(".nvi"):
                continue
            nvi_path = os.path.join(root, fname)
            try:
                nvi_root = _read_xml(nvi_path)
            except ET.ParseError as exc:
                raise RuntimeError(f"Smoke check failed: invalid XML in {nvi_path}: {exc}")
            pkg_name = nvi_root.attrib.get("name")
            if pkg_name and pkg_name not in active_subpkgs and not pkg_name.startswith("HDAudio"):
                continue
            nvi_vars = dict(cfg_vars)
            for s in nvi_root.findall("./strings//string"):
                if "name" in s.attrib and "value" in s.attrib:
                    nvi_vars[s.attrib["name"]] = s.attrib["value"]
            nvi_manifest = nvi_root.find("manifest")
            if nvi_manifest is not None:
                nvi_inactive = set(inactive_filters)
                for flt in nvi_root.findall("filter"):
                    plat = flt.attrib.get("platform", "").lower()
                    plats = [p.strip() for p in plat.split(",") if p.strip()]
                    if plats and "amd64" not in plats:
                        nvi_inactive.add(flt.attrib.get("name", ""))
                for entry in _collect_active_manifest_files(nvi_manifest, nvi_inactive):
                    resolved_entry = entry
                    for _ in range(3):
                        for k, v in nvi_vars.items():
                            resolved_entry = resolved_entry.replace(f"${{{{{k}}}}}", v)
                    if not _resolve_manifest_glob(root, resolved_entry):
                        raise RuntimeError(f"Smoke check failed: missing manifest file '{resolved_entry}' referenced by {nvi_path}")
            checked_nvis += 1

    # 5. Verify DisplayDriver.nvi DOM patch invariants
    dd_nvi_path = os.path.join(unpack_dir, "Display.Driver", "DisplayDriver.nvi")
    if os.path.isfile(dd_nvi_path):
        dd_root = _read_xml(dd_nvi_path)
        phases = {el.attrib.get("phase") for el in dd_root.findall(".//phases//*") if "phase" in el.attrib}
        if "removeCPLInstallData" in phases:
            raise RuntimeError("Smoke check failed: removeCPLInstallData still active in DisplayDriver.nvi!")
        if "cplAppxPackageInstall" in phases or "removeUserInstalledNVCPLAppx" in phases:
            raise RuntimeError("Smoke check failed: Store AppX / PowerShell NVCPL phase still active in DisplayDriver.nvi!")
        if any(f.attrib.get("name", "").replace("/", "\\").lower().startswith("nvcpl\\") for f in dd_root.findall(".//manifest//file")):
            raise RuntimeError("Smoke check failed: NVCPL\\ manifest entries still present in DisplayDriver.nvi!")
        if keep_telemetry and "disableNvtoppsSSDBug" in phases:
            raise RuntimeError("Smoke check failed: disableNvtoppsSSDBug present in DisplayDriver.nvi despite --keep-telemetry!")
        if not keep_telemetry:
            if "disableNvtoppsSSDBug" not in phases:
                raise RuntimeError("Smoke check failed: disableNvtoppsSSDBug missing from DisplayDriver.nvi!")
            if "NGXUpdater" in phases:
                raise RuntimeError("Smoke check failed: NGXUpdater still present in DisplayDriver.nvi!")

    print(f"[+] Smoke Check passed! Verified INF, {cat_candidates[0]}, setup.cfg, and {checked_nvis} NVI manifests.")


def extract_clean_sfx_stub(orig_exe):
    """Dynamically locate PackageLauncher PE end + SFX config block and clear PE security directory."""
    with open(orig_exe, "rb") as f:
        head = f.read(8 * 1024 * 1024)

    idx_cfg = head.find(b";!@Install@!UTF-8!")
    search_start = idx_cfg if idx_cfg != -1 else 0
    idx_7z = head.find(b"7z\xbc\xaf\x27\x1c", search_start)
    if idx_7z == -1:
        raise RuntimeError("Could not locate 7z payload signature in official NVIDIA installer!")

    if pefile:
        pe = pefile.PE(data=head[:idx_7z], fast_load=True)
        try:
            if not pe.sections:
                raise RuntimeError("SFX PE stub has no sections!")
            pe_end = max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)
        finally:
            pe.close()
        if pe_end > idx_7z:
            raise RuntimeError(f"PE end ({pe_end}) overlaps 7z payload offset ({idx_7z})!")
        pe_full = pefile.PE(data=head[:pe_end])
        try:
            sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            pe_full.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx].VirtualAddress = 0
            pe_full.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx].Size = 0
            clean_pe = pe_full.write()
        finally:
            pe_full.close()
    else:
        if idx_cfg == -1 or idx_cfg >= idx_7z:
            raise RuntimeError("Install pefile (`pip install pefile`) or could not find SFX config marker.")
        pe_end = idx_cfg
        pe_part = bytearray(head[:pe_end])
        if len(pe_part) < 0x40:
            raise RuntimeError("SFX PE stub is truncated.")
        e_lfanew = struct.unpack_from("<I", pe_part, 0x3C)[0]
        if e_lfanew + 26 > len(pe_part):
            raise RuntimeError("Invalid e_lfanew in SFX PE stub.")
        magic = struct.unpack_from("<H", pe_part, e_lfanew + 24)[0]
        if magic == 0x10B:
            sec_dir_offset = e_lfanew + 24 + 96 + 4 * 8
        elif magic == 0x20B:
            sec_dir_offset = e_lfanew + 24 + 112 + 4 * 8
        else:
            raise RuntimeError(f"Unsupported PE magic 0x{magic:x} in SFX PE stub.")
        if sec_dir_offset + 8 > len(pe_part):
            raise RuntimeError("Invalid security directory offset in SFX PE stub.")
        struct.pack_into("<II", pe_part, sec_dir_offset, 0, 0)
        clean_pe = bytes(pe_part)

    config_part = head[pe_end:idx_7z]
    print(f"[*] Dynamic SFX stub: PE={pe_end} bytes, Config={len(config_part)} bytes")
    return clean_pe + config_part


def audit_nvidia_package(orig_exe, seven_zip, repo_dir, work_dir):
    """Fast pre-flight contract audit of an official NVIDIA installer without repacking or signing."""
    print("=" * 75)
    print(" OpenFrankenDriver - Pre-Flight NVIDIA Package Audit (--audit)")
    print("=" * 75)
    print(f"[*] Target Installer: {orig_exe}")

    warnings = []
    errors = []

    # 1. SFX stub check
    try:
        extract_clean_sfx_stub(orig_exe)
    except Exception as exc:
        errors.append(f"SFX stub check failed: {exc}")

    # 2. Inventory via 7z l
    listing = subprocess.check_output([seven_zip, "l", orig_exe], text=True, errors="ignore")
    total_files = 0
    total_bytes = 0
    oem_infs = []
    wsl_files = []
    unknown_compressed = []
    nvcpl_entries = []
    dd_all_names = set()
    ext_map = {".dl_": ".dll", ".ex_": ".exe", ".sy_": ".sys"}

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
        if low.startswith("display.driver\\"):
            fname = norm.split("\\")[-1]
            fname_low = fname.lower()
            dd_all_names.add(fname_low)
            stem, suf = os.path.splitext(fname_low)
            if suf in ext_map:
                dd_all_names.add(stem + ext_map[suf])
            if fname_low.endswith(".inf") and fname_low != "nv_dispi.inf" and "\\" not in norm[len("display.driver\\"):]:
                oem_infs.append(fname)
            if is_wsl_filename(fname):
                wsl_files.append((fname, sz))
            if re.search(r"\.[a-z0-9]{2}_$", fname_low) and os.path.splitext(fname_low)[1] not in (".dl_", ".ex_", ".sy_"):
                unknown_compressed.append(norm)
            if low.startswith("display.driver\\nvcpl\\"):
                nvcpl_entries.append(fname)

    print(f"[*] Archive: {total_files} files, {total_bytes / (1024 * 1024):.1f} MB unpacked")
    print(f"[*] Display.Driver OEM INFs to strip: {len(oem_infs)} (keeping nv_dispi.inf)")
    print(f"[*] Display.Driver WSL2 binaries to strip: {len(wsl_files)} ({sum(s for _, s in wsl_files) / (1024 * 1024):.1f} MB)")
    if unknown_compressed:
        warnings.append(f"Unknown compressed extensions in Display.Driver (not .dl_/.ex_/.sy_): {unknown_compressed}")

    # 3. Selective extraction of manifests, INF, and NVCPL
    audit_dir = os.path.join(work_dir, "audit_temp")
    if os.path.exists(audit_dir):
        shutil.rmtree(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    try:
        subprocess.run(
            [
                seven_zip, "x", orig_exe, f"-o{audit_dir}",
                "setup.cfg", "Display.Driver\\DisplayDriver.nvi",
                "Display.Driver\\nv_dispi.inf", "Display.Driver\\NVCPL\\*", "-y",
            ],
            check=True, stdout=subprocess.DEVNULL,
        )

        # 3a. setup.cfg audit
        cfg_path = os.path.join(audit_dir, "setup.cfg")
        cfg_root = _read_xml(cfg_path)
        pkg_ver = cfg_root.attrib.get("version", "<unknown>")
        print(f"[*] setup.cfg version: {pkg_ver}")
        subpkgs = cfg_root.findall("./install/sub-package")
        sp_names = {sp.attrib.get("name", "") for sp in subpkgs}
        new_subpkgs = sorted(n for n in sp_names if n and n not in KNOWN_SETUP_SUBPACKAGES)
        new_nvapp = [
            sp.attrib.get("name", "")
            for sp in subpkgs
            if _is_nvapp_subpackage(sp) and sp.attrib.get("name", "") not in SLIM_SUBPACKAGES
        ]
        if new_nvapp:
            print(f"[+] Auto-detected new IsNvAppComponent bloat subpackages: {new_nvapp}")
        unknown_non_nvapp = [n for n in new_subpkgs if n not in new_nvapp]
        if unknown_non_nvapp:
            warnings.append(f"New unknown <sub-package> entries in setup.cfg: {unknown_non_nvapp}")
        has_pres = any(
            el.attrib.get("name", "").lower().endswith("presentations.cfg")
            for el in cfg_root.findall(".//include")
        )
        print(f"[*] setup.cfg presentations.cfg include present: {has_pres}")

        # 3b. DisplayDriver.nvi audit
        dd_nvi_path = os.path.join(audit_dir, "Display.Driver", "DisplayDriver.nvi")
        dd_root = _read_xml(dd_nvi_path)
        dd_phases = {
            el.attrib["phase"]
            for el in dd_root.findall(".//phases//*")
            if el.tag.lower() in ("exe", "custom") and "phase" in el.attrib
        }
        for expected in ("removeCPLInstallData", "cplAppxPackageInstall", "NGXUpdater"):
            if expected not in dd_phases:
                warnings.append(f"Expected DisplayDriver.nvi phase missing: {expected}")
        new_dd_phases = sorted(p for p in dd_phases if p not in KNOWN_DD_PHASES)
        if new_dd_phases:
            warnings.append(f"New unknown <exe>/<custom> phases in DisplayDriver.nvi: {new_dd_phases}")

        # 3c. nv_dispi.inf & devices.json audit
        inf_path = os.path.join(audit_dir, "Display.Driver", "nv_dispi.inf")
        inf_text, inf_enc = read_inf_text(inf_path)
        print(f"[*] nv_dispi.inf encoding: {inf_enc}")
        sections = _parse_inf_sections(inf_text.splitlines())
        tables = _discover_model_tables(sections)
        print(f"[*] [Manufacturer] amd64 model tables ({len(tables)}): {tables}")

        db_path = os.path.join(repo_dir, "data", "devices.json")
        profiles, devices = _load_device_db(db_path)
        used_secs = set()
        stock_dupes = set()
        for tbl in tables:
            hwid_to_sec, existing_hwids = _parse_table_hwids(sections[tbl])
            try:
                resolved = _resolve_profiles(hwid_to_sec, profiles, tbl)
                used_secs.update(resolved.values())
                for dev in devices:
                    if dev["hwid"] in existing_hwids:
                        stock_dupes.add(dev["hwid"])
            except Exception as exc:
                errors.append(str(exc))

        if stock_dupes:
            warnings.append(f"devices.json HWIDs already present in stock nv_dispi.inf ({len(stock_dupes)}): {sorted(stock_dupes)[:5]}")
        if used_secs and not errors:
            try:
                rm_secs = _collect_rm_addreg_sections(used_secs, sections)
                print(f"[*] Resolved RM1457588 AddReg targets: {sorted(rm_secs)}")
            except Exception as exc:
                errors.append(f"AddReg discovery failed: {exc}")

        # 3d. NVCPL extraction & PE imports dry-run
        nvcpl_out = os.path.join(audit_dir, "_nvcpl_check")
        os.makedirs(nvcpl_out, exist_ok=True)
        try:
            cpl_files = ["nvcplui.exe", "nvcpluir.dll", "nvImage.dll", "NvGpuUtilization.exe", "EULA.txt"]
            cpl_ver = _extract_nvcpl_payload(os.path.join(audit_dir, "Display.Driver", "NVCPL"), nvcpl_out, cpl_files)
            print(f"[*] Display.NVCPL package version: {cpl_ver or '<unspecified>'} (source files: {nvcpl_entries})")
            _verify_nvcpl_pe_imports(nvcpl_out, os.path.join(audit_dir, "Display.Driver"), known_driver_files=dd_all_names)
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
    parser.add_argument("--pfx-pass", default="1234", help="Password for the .pfx certificate (default: 1234)")
    parser.add_argument("--seven-zip", help="Path to 7z.exe")
    parser.add_argument("--signtool", help="Path to signtool.exe")
    parser.add_argument("--makecat", help="Path to makecat.exe")
    parser.add_argument("--keep-telemetry", action="store_true", help="Keep NVIDIA nvtopps telemetry plugin and NGXUpdater enabled")
    parser.add_argument("--slim", action="store_true", help="Legacy alias (slim mode is now enabled by default)")
    parser.add_argument("--full", action="store_true", help="Include NVIDIA App / Overlay / ShadowPlay / FrameViewSDK / presentations")
    parser.add_argument("--keep-oem-infs", action="store_true", help="Keep all 42 OEM/laptop .inf files instead of nv_dispi.inf only")
    parser.add_argument("--keep-wsl", action="store_true", help="Keep ~610 MB of WSL2/Linux .so and ELF binaries in Display.Driver")
    parser.add_argument("--allow-prebuilt-helper", action="store_true", help="Allow fallback to prebuilt src/install_helper.exe if local compilation fails")
    parser.add_argument("--audit", action="store_true", help="Fast pre-flight audit of an NVIDIA installer without repacking or signing")
    args = parser.parse_args()

    slim = not args.full
    keep_oem_infs = args.keep_oem_infs
    keep_wsl = args.keep_wsl
    if keep_oem_infs and not keep_wsl:
        print("[*] --keep-oem-infs enabled: keeping WSL2 files so unmodified OEM INFs stay valid.")
        keep_wsl = True

    repo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    seven_zip = args.seven_zip or find_tool("7z.exe", [r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"])
    if not seven_zip:
        sys.exit("[-] Error: 7z.exe not found. Please install 7-Zip or pass --seven-zip.")

    orig_exe = args.nvidia_exe
    if not orig_exe:
        for d in [repo_dir, os.path.dirname(repo_dir), os.getcwd()]:
            if not os.path.exists(d):
                continue
            for f in os.listdir(d):
                if (f.startswith("ORIGINAL_") or "desktop-win10-win11" in f.lower()) and f.lower().endswith(".exe") and "frankendriver" not in f.lower():
                    orig_exe = os.path.join(d, f)
                    break
            if orig_exe:
                break

    if not orig_exe or not os.path.isfile(orig_exe):
        sys.exit("[-] Error: Official NVIDIA installer .exe not found. Pass --nvidia-exe.")

    work_dir = args.work_dir or os.path.join(repo_dir, "build_temp")
    os.makedirs(work_dir, exist_ok=True)

    if args.audit:
        audit_nvidia_package(orig_exe, seven_zip, repo_dir, work_dir)
        return

    signtool = args.signtool or find_tool("signtool.exe", [
        r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe",
        r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe",
        r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.19041.0\x64\signtool.exe",
    ])
    if not signtool:
        sys.exit("[-] Error: signtool.exe not found. Install Windows SDK or pass --signtool.")

    makecat = args.makecat or find_tool("makecat.exe", [
        r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe",
        r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\makecat.exe",
        r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.19041.0\x64\makecat.exe",
    ])
    if not makecat:
        sys.exit("[-] Error: makecat.exe not found. Install Windows SDK or pass --makecat.")

    print("=" * 75)
    print(" OpenFrankenDriver - Open-Source GPU Driver Master Builder")
    print("=" * 75)
    print(f"[*] Original NVIDIA Installer: {orig_exe}")
    print(f"[*] Profile: {'FULL (with NVIDIA App)' if args.full else 'SLIM (default, NVIDIA App/Telemetry stripped)'}")
    print(f"[*] INF Scope: {'All OEM INFs (--keep-oem-infs)' if keep_oem_infs else 'Desktop/Mutant only (nv_dispi.inf)'}")
    print(f"[*] WSL2 Binaries: {'Kept (--keep-wsl)' if keep_wsl else 'Stripped (~610 MB saved)'}")

    pfx_path, cer_path = resolve_signing_certs(args, repo_dir)

    unpack_dir = os.path.join(work_dir, "driver_unpacked")

    print(f"\n[1/8] Extracting official NVIDIA installer to: {unpack_dir}")
    if os.path.exists(unpack_dir):
        shutil.rmtree(unpack_dir)
    os.makedirs(unpack_dir, exist_ok=True)
    subprocess.run([seven_zip, "x", orig_exe, f"-o{unpack_dir}", "-y"], check=True)

    print("\n[2/8] Patching nv_dispi.inf and trimming Display.Driver manifests...")
    target_inf = os.path.join(unpack_dir, "Display.Driver", "nv_dispi.inf")
    inject_script = os.path.join(repo_dir, "scripts", "inject.py")
    inject_cmd = [sys.executable, inject_script, target_inf]
    if slim:
        inject_cmd.append("--strip-ppc")
    else:
        inject_cmd.append("--keep-nvpcf")
    if not keep_wsl:
        inject_cmd.append("--strip-wsl")
    subprocess.run(inject_cmd, check=True)
    strip_display_driver_bloat(unpack_dir, keep_oem_infs, keep_wsl)
    patch_display_driver_nvi(unpack_dir, args.keep_telemetry)

    print("\n[3/8] Integrating custom subpackages (FrankenDriverCert + Display.NVCPL)...")
    integrate_custom_subpackages(
        unpack_dir,
        repo_dir,
        cer_path,
        signtool=signtool,
        pfx_path=pfx_path,
        pfx_pass=args.pfx_pass,
        allow_prebuilt=args.allow_prebuilt_helper,
    )

    print("\n[4/8] Generating and signing security catalog (nv_disp.cat)...")
    generate_security_catalog(unpack_dir, makecat, signtool, pfx_path, args.pfx_pass)

    print("\n[5/8] Updating setup.cfg...")
    if slim:
        apply_slim_trim(unpack_dir)
    update_setup_cfg(unpack_dir, slim, disable_presentations=not args.full)

    run_smoke_check(unpack_dir, signtool, args.keep_telemetry, slim=slim, keep_oem_infs=keep_oem_infs, keep_wsl=keep_wsl)

    print("\n[7/8] Building monolithic self-extracting archive (-mx=4, d24)...")
    clean_stub = extract_clean_sfx_stub(orig_exe)
    archive_7z = os.path.join(work_dir, "payload.7z")
    subprocess.run(
        [seven_zip, "a", archive_7z, os.path.join(unpack_dir, "*"), "-m0=LZMA2:d24", "-mf=off", "-mx=4", "-ms=on", "-mmt=16"],
        check=True,
    )

    ver_match = re.search(r"(\d{3}\.\d{2})", os.path.basename(orig_exe))
    if ver_match:
        ver_str = ver_match.group(1)
    else:
        cfg_ver = _read_xml(os.path.join(unpack_dir, "setup.cfg")).attrib.get("version", "")
        cfg_match = re.search(r"(\d{3}\.\d{2})", cfg_ver)
        ver_str = cfg_match.group(1) if cfg_match else (cfg_ver or "custom")
    suffix = "_Full_WHQL.exe" if args.full else "_WHQL.exe"
    out_exe = args.output or os.path.join(repo_dir, f"OpenFrankenDriver_{ver_str}{suffix}")

    temp_exe = os.path.join(work_dir, "unsigned.exe")
    with open(temp_exe, "wb") as f_out:
        f_out.write(clean_stub)
        with open(archive_7z, "rb") as f_in:
            while chunk := f_in.read(16 * 1024 * 1024):
                f_out.write(chunk)

    print("\n[8/8] Signing and verifying final monolithic installer...")
    subprocess.run(
        [signtool, "sign", "/f", pfx_path, "/p", args.pfx_pass, "/fd", "SHA256", "/tr", TIMESTAMP_URL, "/td", "SHA256", temp_exe],
        check=True,
    )
    subprocess.run([signtool, "verify", "/pa", temp_exe], check=True)

    if os.path.exists(out_exe):
        os.remove(out_exe)
    shutil.move(temp_exe, out_exe)
    if os.path.exists(unpack_dir):
        shutil.rmtree(unpack_dir, ignore_errors=True)
    if os.path.exists(archive_7z):
        os.remove(archive_7z)

    print("=" * 75)
    print(f"[SUCCESS] Monolithic OpenFrankenDriver ready at:\n--> {out_exe}")
    print("=" * 75)


if __name__ == "__main__":
    main()
