import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_DIR, "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import build as b
import inject as inj


class TestDevicesDatabase(unittest.TestCase):
    def test_real_devices_json_integrity(self):
        db_path = os.path.join(REPO_DIR, "data", "devices.json")
        profiles, fallbacks, devices = inj._read_device_db_full(db_path)
        self.assertTrue(profiles)
        self.assertTrue(devices)
        for src_p, dst_p in fallbacks.items():
            self.assertIn(src_p, profiles)
            self.assertIn(dst_p, profiles)
        for prof, donors in profiles.items():
            self.assertTrue(donors, f"Profile {prof} has empty donor list")
        tokens = set()
        for dev in devices:
            self.assertRegex(dev["hwid"], r"^PCI\\VEN_10DE&DEV_[0-9A-F]{4}")
            self.assertNotIn(dev["token"].upper(), tokens, f"Duplicate token: {dev['token']}")
            tokens.add(dev["token"].upper())


class TestInjectEngine(unittest.TestCase):
    SAMPLE_INF = """[Version]
Signature = "$WINDOWS NT$"

[Manufacturer]
%NVIDIA_A% = NVIDIA_Devices, NTamd64.10.0...17134, \\
    NTamd64.10.0...28000

[NVIDIA_Devices.NTamd64.10.0...17134]
%STOCK% = Section040, PCI\\VEN_10DE&DEV_2204
%EXIST% = Section040, PCI\\VEN_10DE&DEV_249D&SUBSYS_000010DE

[NVIDIA_Devices.NTamd64.10.0...28000]
%STOCK% = Section041, PCI\\VEN_10DE&DEV_2204

[DestinationDirs]
nv_libcuda_copyfiles = 11,lxss\\lib
nv_system32_RS_copyfiles__01 = 13

[SourceDisksFiles]
nvwgf2umx.dll = 1
libcuda.so.1.1 = 1
nvidia-smi = 1
nvidia-smi.exe = 1

[Section040] ; inline comment
CopyINF = nvpcf.inf, nvppc.inf
CopyFiles = nv_system32_RS_copyfiles__01, nv_libcuda_copyfiles
AddReg = nv_miscBase_addreg__01, \\
    nv_commonBase_addreg__01

[Section041]
CopyFiles = nv_libcuda_copyfiles
AddReg = nv_miscBase_addreg__02

[nv_libcuda_copyfiles]
libcuda.so,libcuda_loader.so,,0x00004000

[nv_system32_RS_copyfiles__01]
nvwgf2umx.dll,,,
libcuda.so.1.1,,,
nvidia-smi,,,
nvidia-smi.exe,,,

[nv_commonBase_addreg__01]
HKR,,UserModeDriverNameWsl,%REG_MULTI_SZ%,"%13%\\libnvwgf2umx.so"
HKR,,TestKeep,%REG_DWORD%,1

[nv_miscBase_addreg__01]
; HKR,,RM1457588,%REG_DWORD%,1

[nv_miscBase_addreg__02]

[nv_controlPanel_addreg]
HKR,"Parameters\\Global\\Startup\\RemoveControlPanelClientr",,%REG_DWORD%,0x0
HKR,"Parameters\\Global\\Startup\\ShowStoreNvcplNotification",,%REG_DWORD%,0x0

[Strings]
STOCK = "NVIDIA GeForce RTX 3090"
EXIST = "NVIDIA GeForce RTX 3070m Stock"

[Strings.0409]
EXTRA = "English only"
"""

    def test_utf16_manufacturer_continuations_strings_and_wsl_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            p_inf = os.path.join(td, "nv_dispi.inf")
            with open(p_inf, "w", encoding="utf-16") as f:
                f.write(self.SAMPLE_INF)

            p_db = os.path.join(td, "devices.json")
            with open(p_db, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {"ampere_geforce": ["PCI\\VEN_10DE&DEV_9999", "PCI\\VEN_10DE&DEV_2204"]},
                        "devices": [
                            {"hwid": "PCI\\VEN_10DE&DEV_249D&SUBSYS_000010DE", "name": "RTX 3070m", "profile": "ampere_geforce"},
                            {"hwid": "PCI\\VEN_10DE&DEV_2520&SUBSYS_000010DE", "name": "RTX 3060m", "profile": "ampere_geforce"},
                        ],
                    },
                    f,
                )

            inj.inject(p_inf, db_path=p_db, strip_nvpcf=True, strip_ppc=True, strip_wsl=True)
            out_txt, enc = inj.read_inf_text(p_inf)
            self.assertEqual(enc, "utf-16")
            self.assertIn("DEV_2520&SUBSYS_000010DE", out_txt)
            # 249D was stock in 17134 and injected in 28000 => exactly 2 occurrences
            self.assertEqual(out_txt.count("DEV_249D&SUBSYS_000010DE"), 2)
            # Strings inserted strictly inside [Strings] before [Strings.0409]
            self.assertLess(out_txt.index('NVIDIA_DEV.2520.0000.10DE = "RTX 3060m"'), out_txt.index("[Strings.0409]"))
            # RM1457588 injected ignoring commented line
            self.assertGreaterEqual(out_txt.count("HKR,,RM1457588,%REG_DWORD%,1"), 2)
            # PPC/NVPCF/WSL2 stripped cleanly while Windows nvidia-smi.exe & nvwgf2umx.dll remain
            self.assertNotIn("nvpcf.inf", out_txt.lower())
            self.assertNotIn("nvppc.inf", out_txt.lower())
            self.assertNotIn("nv_libcuda_copyfiles", out_txt.lower())
            self.assertNotIn("usermodedrivernamewsl", out_txt.lower())
            self.assertIn("nvidia-smi.exe", out_txt.lower())
            self.assertIn("nvwgf2umx.dll", out_txt.lower())
            self.assertIn('HKR,"Parameters\\Global\\Startup\\RemoveControlPanelClient",,%REG_DWORD%,0x1', out_txt)
            self.assertIn('HKR,"Parameters\\Global\\Startup\\ShowStoreNvcplNotification",,%REG_DWORD%,0x1', out_txt)
            self.assertIn('HKR,"Parameters\\Global\\Startup\\ShowStoreNvcplUpgradeNotification",,%REG_DWORD%,0x1', out_txt)
            self.assertNotIn("RemoveControlPanelClientr", out_txt)

    def test_missing_donor_fails_loudly_without_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            p_inf = os.path.join(td, "nv_dispi.inf")
            with open(p_inf, "w", encoding="latin1") as f:
                f.write(self.SAMPLE_INF)
            p_db = os.path.join(td, "devices.json")
            with open(p_db, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {"ampere_geforce": ["PCI\\VEN_10DE&DEV_DEAD"]},
                        "devices": [{"hwid": "PCI\\VEN_10DE&DEV_2520&SUBSYS_000010DE", "name": "RTX 3060m", "profile": "ampere_geforce"}],
                    },
                    f,
                )
            with self.assertRaises(RuntimeError):
                inj.inject(p_inf, db_path=p_db)

    def test_per_section_rm1457588_and_multiline_wsl_reg_multi_sz(self):
        inf_text = (
            "[Version]\r\nSignature = \"$WINDOWS NT$\"\r\n\r\n"
            "[Manufacturer]\r\n%NVIDIA_A% = NVIDIA_Devices, NTamd64.10.0...17134\r\n\r\n"
            "[NVIDIA_Devices.NTamd64.10.0...17134]\r\n"
            "%D1% = SecGood, PCI\\VEN_10DE&DEV_2204\r\n"
            "%D2% = SecBad, PCI\\VEN_10DE&DEV_2B85\r\n\r\n"
            "[SecGood]\r\n"
            "CopyFiles = nv_custom_wsl_copyfiles\r\n"
            "AddReg = nv_miscBase_addreg__01, nv_wsl_addreg\r\n\r\n"
            "[SecBad]\r\n"
            "AddReg = nv_other_renamed_addreg\r\n\r\n"
            "[nv_miscBase_addreg__01]\r\n"
            "HKR,,RM1457588,%REG_DWORD%,0\r\n\r\n"
            "[nv_other_renamed_addreg]\r\n"
            "HKR,,OtherKey,%REG_DWORD%,1\r\n\r\n"
            "[nv_custom_wsl_copyfiles]\r\n"
            "libcustom_wsl.so,,,\r\n\r\n"
            "[nv_wsl_addreg]\r\n"
            "HKR,,UserModeDriverNameWsl,%REG_MULTI_SZ%,\\\r\n"
            "\"%13%\\libone.so\",\\\r\n"
            "\"%13%\\libtwo.so\"\r\n"
            "HKR,,KeepOther,%REG_DWORD%,1\r\n\r\n"
            "[Strings]\r\nD1 = \"RTX 3090\"\r\nD2 = \"RTX 5090\"\r\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p_inf = os.path.join(td, "nv_dispi.inf")
            with open(p_inf, "w", encoding="utf-8", newline="") as f:
                f.write(inf_text)
            p_db_fail = os.path.join(td, "db_fail.json")
            with open(p_db_fail, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {"ampere": ["PCI\\VEN_10DE&DEV_2204"], "blackwell": ["PCI\\VEN_10DE&DEV_2B85"]},
                        "devices": [{"hwid": "PCI\\VEN_10DE&DEV_2C18&SUBSYS_000010DE", "name": "RTX 5090m", "profile": "blackwell"}],
                    },
                    f,
                )
            inj.inject(p_inf, db_path=p_db_fail)
            fb_txt, _ = inj.read_inf_text(p_inf)
            self.assertIn("AddReg = OpenFrankenDriver_RM_AddReg", fb_txt)
            self.assertIn("[OpenFrankenDriver_RM_AddReg]", fb_txt)
            self.assertIn("HKR,,RM1457588,%REG_DWORD%,1", fb_txt)

            # Re-write clean INF without fallback section to test dynamic WSL CopyFiles + multiline REG_MULTI_SZ stripping
            with open(p_inf, "w", encoding="utf-8", newline="") as f:
                f.write(inf_text)
            p_db_ok = os.path.join(td, "db_ok.json")
            with open(p_db_ok, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {"ampere": ["PCI\\VEN_10DE&DEV_2204"]},
                        "devices": [{"hwid": "PCI\\VEN_10DE&DEV_2520&SUBSYS_000010DE", "name": "RTX 3060m", "profile": "ampere"}],
                    },
                    f,
                )
            inj.inject(p_inf, db_path=p_db_ok, strip_wsl=True)
            out_txt, _ = inj.read_inf_text(p_inf)
            self.assertNotIn("nv_custom_wsl_copyfiles", out_txt.lower())
            self.assertNotIn("libone.so", out_txt.lower())
            self.assertNotIn("libtwo.so", out_txt.lower())
            self.assertIn("HKR,,KeepOther,%REG_DWORD%,1", out_txt)

    def test_inject_crlf_no_cr_cr_lf_delreg_guard_and_stock_hwid_rm(self):
        inf_crlf = (
            "[Version]\r\n"
            "Signature = \"$WINDOWS NT$\"\r\n\r\n"
            "[Manufacturer]\r\n"
            "%NVIDIA_A% = NVIDIA_Devices, NTamd64.10.0...17134\r\n\r\n"
            "[NVIDIA_Devices.NTamd64.10.0...17134]\r\n"
            "%STOCK% = Section040, PCI\\VEN_10DE&DEV_2204\r\n"
            "%STOCK_OVERLAP% = Section041, PCI\\VEN_10DE&DEV_249D&SUBSYS_000010DE\r\n\r\n"
            "[Section040]\r\n"
            "AddReg = nv_miscBase_addreg__01\r\n\r\n"
            "[Section041]\r\n"
            "AddReg = nv_miscBase_addreg__02\r\n\r\n"
            "[nv_miscBase_addreg__01]\r\n"
            "HKR,,RM1457588,%REG_DWORD%,0\r\n\r\n"
            "[nv_miscBase_addreg__02]\r\n"
            "HKR,,ExistingKey,%REG_DWORD%,1\r\n\r\n"
            "[nv_Startup_delreg]\r\n"
            "HKR,\"Parameters\\Global\\Startup\\RemoveControlPanelClient\"\r\n\r\n"
            "[Strings]\r\n"
            "STOCK = \"RTX 3090\"\r\n"
            "STOCK_OVERLAP = \"RTX 3070m Stock\"\r\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p_inf = os.path.join(td, "nv_dispi.inf")
            with open(p_inf, "w", encoding="utf-8", newline="") as f:
                f.write(inf_crlf)
            p_db = os.path.join(td, "devices.json")
            with open(p_db, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {"ampere": ["PCI\\VEN_10DE&DEV_2204"]},
                        "devices": [
                            {"hwid": "PCI\\VEN_10DE&DEV_249D&SUBSYS_000010DE", "name": "RTX 3070m", "profile": "ampere"},
                            {"hwid": "PCI\\VEN_10DE&DEV_2520&SUBSYS_000010DE", "name": "RTX 3060m", "profile": "ampere"},
                        ],
                    },
                    f,
                )
            inj.inject(p_inf, db_path=p_db)
            with open(p_inf, "rb") as f:
                raw = f.read()
            self.assertNotIn(b"\r\r\n", raw)
            self.assertIn(b"\r\n", raw)
            out_txt = raw.decode("utf-8")
            sec02 = out_txt.split("[nv_miscBase_addreg__02]", 1)[1].split("[nv_Startup_delreg]", 1)[0]
            self.assertIn("HKR,,RM1457588,%REG_DWORD%,1", sec02)
            # DelReg section must not be turned into AddReg lines with %REG_DWORD%,0x1
            delreg_part = out_txt.split("[nv_Startup_delreg]", 1)[1].split("[Strings]", 1)[0]
            self.assertNotIn("0x1", delreg_part)

    def test_multiline_copyinf_amd64_sourcedisks_and_rm_zero(self):
        inf_content = """[Version]
Signature = "$WINDOWS NT$"

[Manufacturer]
%NVIDIA_A% = NVIDIA_Devices, NTamd64.10.0...17134

[NVIDIA_Devices.NTamd64.10.0...17134]
%STOCK% = Section040, PCI\\VEN_10DE&DEV_2204

[SourceDisksFiles.amd64]
nvwgf2umx.dll = 1
libcuda.so = 1
nvidia-smi.exe = 1

[Section040]
CopyINF = \\
    nvpcf.inf, \\
    nvppc.inf, \\
    nv_other.inf
CopyFiles = \\
    nv_system32_RS_copyfiles__01, \\
    nv_libcuda_copyfiles
AddReg = nv_renamed_rm_addreg__01

[nv_libcuda_copyfiles]
libcuda.so,,,0x00004000

[nv_system32_RS_copyfiles__01]
nvwgf2umx.dll,,,
libcuda.so,,,
nvidia-smi.exe,,,

[nv_renamed_rm_addreg__01]
HKR,,RM1457588,%REG_DWORD%,0

[Strings]
STOCK = "NVIDIA GeForce RTX 3090"
NVPPC = "keep me in Strings nvppc.inf"
"""
        with tempfile.TemporaryDirectory() as td:
            p_inf = os.path.join(td, "nv_dispi.inf")
            with open(p_inf, "w", encoding="utf-8") as f:
                f.write(inf_content)
            p_db = os.path.join(td, "devices.json")
            with open(p_db, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {"ampere": ["PCI\\VEN_10DE&DEV_2204"]},
                        "devices": [{"hwid": "PCI\\VEN_10DE&DEV_2520&SUBSYS_000010DE", "name": "RTX 3060m", "profile": "ampere"}],
                    },
                    f,
                )

            inj.inject(p_inf, db_path=p_db, strip_nvpcf=True, strip_ppc=True, strip_wsl=True)
            with open(p_inf, "rb") as f:
                raw_out = f.read()
            self.assertNotIn(b"\r\r\n", raw_out)
            self.assertNotIn(b"nv_other.inf\n", raw_out)
            self.assertIn(b"CopyINF = nv_other.inf\r\n", raw_out)
            out_txt = raw_out.decode("utf-8")
            self.assertIn("nv_other.inf", out_txt)
            self.assertIn("NVPPC = \"keep me in Strings nvppc.inf\"", out_txt)
            self.assertIn("HKR,,RM1457588,%REG_DWORD%,1", out_txt)
            self.assertNotIn("RM1457588,%REG_DWORD%,0", out_txt)
            self.assertNotIn("nv_libcuda_copyfiles", out_txt.lower())
            # SourceDisksFiles.amd64 stripped libcuda.so, kept windows files
            sdf_section = out_txt.split("[SourceDisksFiles.amd64]", 1)[1].split("[Section040]", 1)[0]
            self.assertNotIn("libcuda.so", sdf_section.lower())
            self.assertIn("nvwgf2umx.dll", sdf_section.lower())
            # CopyINF stripped nvpcf.inf & nvppc.inf cleanly
            sec40 = out_txt.split("[Section040]", 1)[1].split("[nv_", 1)[0]
            self.assertNotIn("nvpcf.inf", sec40.lower())
            self.assertNotIn("nvppc.inf", sec40.lower())


class TestBuildXmlAndGate(unittest.TestCase):
    def test_dom_patching_idempotent_and_auto_detects_nvapp(self):
        with tempfile.TemporaryDirectory() as td:
            dd_dir = os.path.join(td, "Display.Driver")
            nvi2_dir = os.path.join(td, "NVI2")
            os.makedirs(dd_dir, exist_ok=True)
            os.makedirs(nvi2_dir, exist_ok=True)
            for fn in ("presentations.cfg", "presentations.dll", "progress.htm"):
                with open(os.path.join(nvi2_dir, fn), "w", encoding="utf-8") as f:
                    f.write("x")

            nvi_path = os.path.join(dd_dir, "DisplayDriver.nvi")
            with open(nvi_path, "w", encoding="utf-8") as f:
                f.write(
                    '''<?xml version="1.0" encoding="utf-8"?>
<nvi name="Display.Driver">
  <strings>
    <string name="cplStoreAppUninstallArg" value="Remove-AppxProvisionedPackage -Online"/>
  </strings>
  <manifest><file sizeKB="10" name="NVCPL\\foo.appx"/><file name="nvlddmkm.sys"/></manifest>
  <phases>
    <custom action="removeCPLInstallData" phase="removeCPLInstallData" when="install"/>
    <if filter="minRS1">
      <if filter="!isDeclarative">
        <exe when="install" phase="removeStoreCPLApp"><arg value="z"/></exe>
        <standard phase="deleteStoreAppRegKeys" when="install"><deleteRegistry keyName="k" valueName="v"/></standard>
      </if>
    </if>
    <if filter="minRS1"><exe when="install" phase="cplAppxPackageInstall"><arg value="x"/></exe></if>
    <exe when="install" phase="removeUserInstalledNVCPLAppx"><arg value="y"/></exe>
    <setPropertyIf phase="CheckIfNvCplUIPresent" boolProperty="IsNvCplUIPresent" value="true" when="install"/>
    <exe phase="removeStoreCPLAppIfNvCplUiPresent" when="install"><arg value="w"/></exe>
    <custom phase="NGXUpdater" action="invokeNGXUpdater" when="install"/>
  </phases>
</nvi>'''
                )

            b.patch_display_driver_nvi(td, keep_telemetry=False)
            b.patch_display_driver_nvi(td, keep_telemetry=False)
            root_nvi = b._read_xml(nvi_path)
            phases = {e.attrib.get("phase") for e in root_nvi.findall(".//phases//*") if "phase" in e.attrib}
            self.assertIn("disableNvtoppsSSDBug", phases)
            self.assertIn("removeStoreCPLApp", phases)
            self.assertIn("deleteStoreAppRegKeys", phases)
            remove_el = next(e for e in root_nvi.findall(".//phases//*") if e.attrib.get("phase") == "removeStoreCPLApp")
            self.assertEqual(remove_el.attrib.get("onError"), "ignore")
            uninstall_arg = next(
                s.attrib.get("value", "") for s in root_nvi.findall("./strings/string") if s.attrib.get("name") == "cplStoreAppUninstallArg"
            )
            self.assertIn("-ErrorAction SilentlyContinue", uninstall_arg)
            self.assertFalse(root_nvi.findall(".//if[@filter='!isDeclarative']"))
            self.assertFalse(
                phases
                & {
                    "removeCPLInstallData",
                    "cplAppxPackageInstall",
                    "removeUserInstalledNVCPLAppx",
                    "CheckIfNvCplUIPresent",
                    "removeStoreCPLAppIfNvCplUiPresent",
                    "NGXUpdater",
                }
            )
            self.assertEqual([el.attrib["name"] for el in root_nvi.findall(".//manifest//file")], ["nvlddmkm.sys"])

            cfg_path = os.path.join(td, "setup.cfg")
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write(
                    '''<?xml version="1.0" encoding="utf-8"?>
<setup>
  <include select="/presentations/*" name="${{ResourcesDirectory}}\\presentations.cfg"/>
  <install>
    <sub-package disposition="critical" name="Display.Driver"/>
    <sub-package name="FutureNvAppBloat"><properties><bool name="IsNvAppComponent" value="true"/></properties></sub-package>
    <sub-package name="FutureTelemetryWithoutFlag"/>
    <sub-package name="Display.PhysX"><dependencies><package package="FutureNvAppBloat" type="after"/></dependencies></sub-package>
  </install>
  <manifest><file name="NVI2/presentations.cfg"/><file name="setup.exe"/></manifest>
</setup>'''
                )
            b.update_setup_cfg(td, slim=True, disable_presentations=True)
            root_cfg = b._read_xml(cfg_path)
            sp_names = [sp.attrib["name"] for sp in root_cfg.findall("./install/sub-package")]
            self.assertEqual(sp_names, ["FrankenDriverCert", "Display.NVCPL", "Display.Driver", "Display.PhysX"])
            fd_sp = next(sp for sp in root_cfg.findall("./install/sub-package") if sp.attrib["name"] == "FrankenDriverCert")
            self.assertEqual(fd_sp.attrib.get("disposition"), "critical")
            dd_sp = next(sp for sp in root_cfg.findall("./install/sub-package") if sp.attrib["name"] == "Display.Driver")
            fd_deps = {d.attrib.get("type") for d in dd_sp.findall("./dependencies/package") if d.attrib.get("package") == "FrankenDriverCert"}
            self.assertEqual(fd_deps, {"after", "requires"})
            self.assertFalse(root_cfg.findall(".//include"))
            self.assertEqual([el.attrib["name"] for el in root_cfg.findall(".//manifest/file")], ["setup.exe"])
            self.assertFalse(root_cfg.findall("./install/sub-package[@name='Display.PhysX']/dependencies/package"))

    def test_msixbundle_extraction_and_version_read(self):
        with tempfile.TemporaryDirectory() as td:
            src_dir = os.path.join(td, "NVCPL")
            out_dir = os.path.join(td, "out")
            os.makedirs(src_dir, exist_ok=True)
            os.makedirs(out_dir, exist_ok=True)

            with zipfile.ZipFile(os.path.join(src_dir, "00_Microsoft.VCLibs.appx"), "w") as zf:
                zf.writestr("vclibs.dll", b"decoy")

            inner_x64 = io.BytesIO()
            with zipfile.ZipFile(inner_x64, "w") as zf:
                for fn in b.NVCPL_REQUIRED_FILES:
                    zf.writestr(fn, b"ok")
                zf.writestr("AppxManifest.xml", '<Package><Identity Name="NVIDIACorp.NVIDIAControlPanel" Version="8.1.999.0"/></Package>')

            inner_x86 = io.BytesIO()
            with zipfile.ZipFile(inner_x86, "w") as zf:
                zf.writestr("dummy.txt", b"x86")

            with zipfile.ZipFile(os.path.join(src_dir, "NVIDIAControlPanel.msixbundle"), "w") as zf:
                zf.writestr("NVCPL_x86.msix", inner_x86.getvalue())
                zf.writestr("NVCPL_x64.msix", inner_x64.getvalue())

            ver = b._extract_nvcpl_payload(src_dir, out_dir, b.NVCPL_REQUIRED_FILES)
            self.assertEqual(ver, "8.1.999.0")
            self.assertTrue(os.path.isfile(os.path.join(out_dir, "nvcplui.exe")))

            # Verify .mui localization layout fails loudly instead of silently dropping UI resources
            with zipfile.ZipFile(os.path.join(src_dir, "NVIDIAControlPanel.msixbundle"), "w") as zf:
                bad_inner = io.BytesIO()
                with zipfile.ZipFile(bad_inner, "w") as izf:
                    for fn in b.NVCPL_REQUIRED_FILES:
                        izf.writestr(fn, b"ok")
                    izf.writestr("en-US/nvcpluir.dll.mui", b"mui")
                zf.writestr("NVCPL_x64.msix", bad_inner.getvalue())
            with self.assertRaises(RuntimeError):
                b._extract_nvcpl_payload(src_dir, out_dir, b.NVCPL_REQUIRED_FILES)

    def test_verify_inf_consistency_catches_missing_sourcedisk_file(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "nv_dispi.inf"), "w", encoding="utf-8") as f:
                f.write("x")
            inf_text = (
                "[SourceDisksFiles]\n"
                "missing_driver.dll = 1\n"
                "[nv_miscBase_addreg__01]\n"
                "HKR,,RM1457588,%REG_DWORD%,1\n"
            )
            with self.assertRaises(RuntimeError):
                b._verify_inf_consistency(td, inf_text, slim=True, keep_oem_infs=False, keep_wsl=False)

            with open(os.path.join(td, "existing.dll"), "wb") as f:
                f.write(b"1")
            inf_copyinf = (
                "[SourceDisksFiles]\n"
                "existing.dll = 1\n"
                "[Section001]\n"
                "CopyINF = deleted_oem.inf\n"
                "[nv_miscBase_addreg__01]\n"
                "HKR,,RM1457588,%REG_DWORD%,1\n"
            )
            with self.assertRaises(RuntimeError):
                b._verify_inf_consistency(td, inf_copyinf, slim=False, keep_oem_infs=False, keep_wsl=False)

            inf_conflict_rm = (
                "[SourceDisksFiles]\n"
                "existing.dll = 1\n"
                "[nv_miscBase_addreg__01]\n"
                "HKR,,RM1457588,%REG_DWORD%,1\n"
                "[nv_renamed_addreg__02]\n"
                "HKR,,RM1457588,%REG_DWORD%,0\n"
            )
            with self.assertRaises(RuntimeError):
                b._verify_inf_consistency(td, inf_conflict_rm, slim=True, keep_oem_infs=False, keep_wsl=False)

    @unittest.skipIf(b.pefile is None, "pefile not installed")
    def test_extract_clean_sfx_stub_with_real_pefile(self):
        # Build minimal valid PE32 with 1 section and nonzero Security DataDirectory
        pe_buf = bytearray(0x400)
        pe_buf[0:2] = b"MZ"
        e_lfanew = 0x80
        struct.pack_into("<I", pe_buf, 0x3C, e_lfanew)
        pe_buf[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
        # COFF header: Machine=x86, NumberOfSections=1, SizeOfOptionalHeader=224, Characteristics=0x102
        struct.pack_into("<HHIIIHH", pe_buf, e_lfanew + 4, 0x014C, 1, 0, 0, 0, 224, 0x0102)
        opt = e_lfanew + 24
        struct.pack_into("<H", pe_buf, opt, 0x10B)  # PE32 magic
        struct.pack_into("<I", pe_buf, opt + 28, 0x400000)  # ImageBase
        struct.pack_into("<II", pe_buf, opt + 32, 0x1000, 0x200)  # SectionAlignment, FileAlignment
        struct.pack_into("<II", pe_buf, opt + 56, 0x2000, 0x200)  # SizeOfImage, SizeOfHeaders
        struct.pack_into("<I", pe_buf, opt + 92, 16)  # NumberOfRvaAndSizes
        sec_dir = opt + 96 + 4 * 8
        struct.pack_into("<II", pe_buf, sec_dir, 0x400, 0x100)  # Simulated embedded signature
        # Section header right after OptionalHeader
        sh = opt + 224
        pe_buf[sh:sh + 8] = b".text\x00\x00\x00"
        struct.pack_into("<IIII", pe_buf, sh + 8, 0x10, 0x1000, 0x200, 0x200)
        cfg = b";!@Install@!UTF-8!\n;!@InstallEnd@!"
        payload = b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32

        with tempfile.TemporaryDirectory() as td:
            orig_exe = os.path.join(td, "real_pe.exe")
            with open(orig_exe, "wb") as f:
                f.write(pe_buf + cfg + payload)
            out = b.extract_clean_sfx_stub(orig_exe)
            pe_out = b.pefile.PE(data=out)
            try:
                sec = pe_out.OPTIONAL_HEADER.DATA_DIRECTORY[b.pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
                self.assertEqual((sec.VirtualAddress, sec.Size), (0, 0))
            finally:
                pe_out.close()
            self.assertIn(b";!@Install@!UTF-8!", out)

    def test_inject_sfx_setup_args(self):
        cfg = (
            b';!@Install@!UTF-8!\r\n'
            b'ExecuteFile="\r\nfunction OnInit() {\r\n  return true;\r\n}"\r\n'
            b'ExecuteParameters=""\r\n'
            b'RunProgram=".\\\\setup.exe"\r\n'
            b';!@InstallEnd@!'
        )
        out = b._inject_sfx_setup_args(cfg, r"-log:C:\OpenFrankenDriver_Log -loglevel:6").decode("utf-8")
        self.assertIn('ExecuteFile="setup.exe"\r\n', out)
        self.assertIn('ExecuteParameters="-log:C:\\OpenFrankenDriver_Log -loglevel:6"\r\n', out)
        self.assertNotIn("function OnInit", out)
        self.assertIn('RunProgram=".\\\\setup.exe"', out)
        self.assertEqual(b._resolve_sfx_setup_args(r"C:\OpenFrankenDriver_Log"), r"-log:C:\OpenFrankenDriver_Log -loglevel:6")
        self.assertIsNone(b._resolve_sfx_setup_args(r"C:\OpenFrankenDriver_Log", no_install_log=True))
        self.assertIsNone(b._resolve_sfx_setup_args(""))

    def test_nvi_templates_contracts(self):
        nvcpl_nvi = b._read_xml(os.path.join(REPO_DIR, "src", "NVCPL.nvi"))
        with open(os.path.join(REPO_DIR, "src", "NVCPL.nvi"), encoding="utf-8") as f:
            raw_nvcpl = f.read()
        self.assertNotIn('"HKLM\\', raw_nvcpl)
        deps = {(d.attrib.get("package"), d.attrib.get("type")) for d in nvcpl_nvi.findall("./dependencies/package")}
        self.assertIn(("Display.Driver", "requires"), deps)
        manifest_names = {el.attrib.get("name") for el in nvcpl_nvi.findall("./manifest/file")}
        self.assertTrue({"NVCPL.nvi", "install_helper.exe", "nvcplui.exe", "EULA.txt"}.issubset(manifest_names))
        arp_icon = next(
            (el.attrib.get("value", "") for el in nvcpl_nvi.findall("./properties/string") if el.attrib.get("name") == "ArpIcon"),
            "",
        )
        self.assertNotIn("${{InstallLocation}}", arp_icon)
        self.assertIn("${{NvidiaProgramFiles}}", arp_icon)
        self.assertEqual(nvcpl_nvi.attrib.get("versionText"), "${{versionText}}")
        self.assertIn("RegisterAppPaths", raw_nvcpl)
        self.assertIn("RegisterContextMenu", raw_nvcpl)
        self.assertIn("RegisterNvTweak", raw_nvcpl)
        self.assertIn("EnableNvcplUIOnDCH", raw_nvcpl)
        deploy_el = next((el for el in nvcpl_nvi.findall("./phases/exe") if el.attrib.get("phase") == "deployControlPanelFiles"), None)
        self.assertIsNotNone(deploy_el)
        self.assertEqual(deploy_el.attrib.get("when"), "install")
        root_str_names = {el.attrib.get("name") for el in nvcpl_nvi.findall("./strings/string")}
        self.assertTrue({"title", "arpDisplayName", "MenuTitle", "description"}.issubset(root_str_names))

        fd_path = os.path.join(REPO_DIR, "src", "FrankenDriver.nvi")
        fd_nvi = b._read_xml(fd_path)
        self.assertEqual(fd_nvi.attrib.get("name"), "FrankenDriverCert")
        self.assertEqual(fd_nvi.attrib.get("disposition"), "critical")
        self.assertEqual(fd_nvi.attrib.get("bare"), "false")
        cer_args = [el for el in fd_nvi.findall(".//phases/exe/arg") if "FrankenDriver.cer" in el.attrib.get("value", "")]
        self.assertEqual(len(cer_args), 2)
        self.assertTrue(all(el.attrib.get("quote") in (None, "none") for el in cer_args))
        b._verify_nvi_arg_quotes(fd_nvi, "src/FrankenDriver.nvi")
        b._verify_nvi_arg_quotes(nvcpl_nvi, "src/NVCPL.nvi")
        with self.assertRaises(RuntimeError):
            b._verify_nvi_arg_quotes(b.ET.fromstring('<nvi><phases><exe><arg value="x" quote="true"/></exe></phases></nvi>'), "bad.nvi")
        self.assertEqual({el.attrib.get("name") for el in fd_nvi.findall("./manifest/file")}, {"FrankenDriver.nvi", "FrankenDriver.cer"})

    def test_apply_slim_trim_and_setup_cfg_full_mode(self):
        with tempfile.TemporaryDirectory() as td:
            for d in ("ShadowPlay", "NVPCF", "PPC", "FutureBloatDir", "NvApp/PrivacyPolicy", "NvApp/FunctionalConsent_1", "NvApp/cef"):
                os.makedirs(os.path.join(td, d), exist_ok=True)
                with open(os.path.join(td, d, "f.txt"), "w") as f:
                    f.write("x")
            with open(os.path.join(td, "ShadowPlay", "ShadowPlay.nvi"), "w", encoding="utf-8") as f:
                f.write('<nvi name="ShadowPlay"/>')
            with open(os.path.join(td, "FutureBloatDir", "Future.nvi"), "w", encoding="utf-8") as f:
                f.write('<nvi name="FutureNvAppBloat"/>')
            with open(os.path.join(td, "NvApp", "EULA.txt"), "w") as f:
                f.write("eula")
            b.apply_slim_trim(td, removed_subpackages={"FutureNvAppBloat"})
            self.assertFalse(os.path.exists(os.path.join(td, "ShadowPlay")))
            self.assertFalse(os.path.exists(os.path.join(td, "NVPCF")))
            self.assertFalse(os.path.exists(os.path.join(td, "PPC")))
            self.assertFalse(os.path.exists(os.path.join(td, "FutureBloatDir")))
            self.assertFalse(os.path.exists(os.path.join(td, "NvApp", "cef")))
            self.assertTrue(os.path.isfile(os.path.join(td, "NvApp", "EULA.txt")))
            self.assertTrue(os.path.isdir(os.path.join(td, "NvApp", "FunctionalConsent_1")))

            dd_dir = os.path.join(td, "Display.Driver")
            os.makedirs(dd_dir, exist_ok=True)
            for fn in ("nv_dispi.inf", "nvpcf.inf", "oem_other.inf"):
                with open(os.path.join(dd_dir, fn), "w", encoding="utf-8") as f:
                    f.write("[Version]\n")
            b.strip_display_driver_bloat(td, keep_oem_infs=False, keep_wsl=True, preserve_infs={"nvpcf.inf"})
            self.assertTrue(os.path.isfile(os.path.join(dd_dir, "nv_dispi.inf")))
            self.assertTrue(os.path.isfile(os.path.join(dd_dir, "nvpcf.inf")))
            self.assertFalse(os.path.isfile(os.path.join(dd_dir, "oem_other.inf")))

            cfg_path = os.path.join(td, "setup.cfg")
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write(
                    '''<?xml version="1.0" encoding="utf-8"?>
<setup>
  <include select="/presentations/*" name="${{ResourcesDirectory}}\\presentations.cfg"/>
  <install><sub-package name="Display.Driver"/><sub-package name="ShadowPlay"/></install>
</setup>'''
                )
            b.update_setup_cfg(td, slim=False, disable_presentations=False)
            root_cfg = b._read_xml(cfg_path)
            names = [sp.attrib["name"] for sp in root_cfg.findall("./install/sub-package")]
            self.assertIn("ShadowPlay", names)
            self.assertIn("Display.NVCPL", names)
            self.assertIn("FrankenDriverCert", names)
            self.assertTrue(root_cfg.findall(".//include"))

    def test_generate_security_catalog_hash_tags_and_cdf_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            dd = os.path.join(td, "Display.Driver")
            os.makedirs(os.path.join(dd, "SubA"), exist_ok=True)
            os.makedirs(os.path.join(dd, "SubB"), exist_ok=True)
            for p in (os.path.join(dd, "SubA_dup.dll"), os.path.join(dd, "SubA", "dup.dll"), os.path.join(dd, "SubB", "dup.dll")):
                with open(p, "wb") as f:
                    f.write(b"123")

            captured_cdf = {}

            def fake_run(cmd, **kwargs):
                if cmd[0] == "makecat.exe":
                    with open(os.path.join(dd, "nv_disp.cdf"), encoding="utf-8") as f:
                        captured_cdf["text"] = f.read()
                    with open(os.path.join(dd, "nv_disp.cat"), "wb") as f:
                        f.write(b"CAT")
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch("subprocess.run", side_effect=fake_run):
                b.generate_security_catalog(td, "makecat.exe", "signtool.exe", "cert.pfx", "1234")

            self.assertFalse(os.path.exists(os.path.join(dd, "nv_disp.cdf")))
            hash_tags = [line.split("=", 1)[0][6:] for line in captured_cdf["text"].splitlines() if line.startswith("<HASH>")]
            self.assertEqual(len(hash_tags), len(set(hash_tags)))
            self.assertEqual(len(hash_tags), 3)

    @unittest.skipIf(b.pefile is None, "pefile not installed")
    def test_verify_nvcpl_pe_imports_real_pe_and_rejects_uwp(self):
        helper_src = os.path.join(REPO_DIR, "src", "install_helper.exe")
        with open(helper_src, "rb") as f:
            helper_bytes = f.read()
        with tempfile.TemporaryDirectory() as td:
            nvcpl_dir = os.path.join(td, "Display.NVCPL")
            drv_dir = os.path.join(td, "Display.Driver")
            os.makedirs(nvcpl_dir, exist_ok=True)
            os.makedirs(os.path.join(drv_dir, "sub"), exist_ok=True)
            with open(os.path.join(drv_dir, "sub", "nvapi64.dl_"), "wb") as f:
                f.write(b"comp")
            self.assertIn("nvapi64.dll", b._collect_driver_filenames(drv_dir))

            pe_path = os.path.join(nvcpl_dir, "install_helper.exe")
            with open(pe_path, "wb") as f:
                f.write(helper_bytes)
            b._verify_nvcpl_pe_imports(nvcpl_dir)

            # Mutate SHELL32.dll import name to an illegal UWP *_app.dll without mocks
            mutated_uwp = re.sub(rb"shell32\.dll", b"bad_app.dll", helper_bytes, count=1, flags=re.IGNORECASE)
            self.assertNotEqual(mutated_uwp, helper_bytes)
            with open(pe_path, "wb") as f:
                f.write(mutated_uwp)
            with self.assertRaises(RuntimeError):
                b._verify_nvcpl_pe_imports(nvcpl_dir)

            # Mutate SHELL32.dll to a non-existent DLL (not in local_bins or System32)
            mutated_drv = re.sub(rb"shell32\.dll", b"nvcustm.dll", helper_bytes, count=1, flags=re.IGNORECASE)
            with open(pe_path, "wb") as f:
                f.write(mutated_drv)
            with self.assertRaises(RuntimeError):
                b._verify_nvcpl_pe_imports(nvcpl_dir)

            # Mutate SHELL32.dll to msvcp14.dll and vcomp14.dll (both 11 bytes) -> requires allow_msvcrt=True
            for crt_dll in (b"msvcp14.dll", b"vcomp14.dll"):
                mutated_crt = re.sub(rb"shell32\.dll", crt_dll, helper_bytes, count=1, flags=re.IGNORECASE)
                with open(pe_path, "wb") as f:
                    f.write(mutated_crt)
                b._verify_nvcpl_pe_imports(nvcpl_dir, allow_msvcrt=True)
                with self.assertRaises(RuntimeError):
                    b._verify_nvcpl_pe_imports(nvcpl_dir, allow_msvcrt=False)

    def test_smoke_check_catches_rm_zero_and_missing_requires(self):
        with tempfile.TemporaryDirectory() as td:
            dd = os.path.join(td, "Display.Driver")
            fd = os.path.join(td, "FrankenDriver")
            cp = os.path.join(td, "Display.NVCPL")
            os.makedirs(dd, exist_ok=True)
            os.makedirs(fd, exist_ok=True)
            os.makedirs(cp, exist_ok=True)

            with open(os.path.join(dd, "nv_disp.cat"), "wb") as f:
                f.write(b"CAT")
            with open(os.path.join(dd, "nvlddmkm.sys"), "wb") as f:
                f.write(b"SYS")
            with open(os.path.join(fd, "FrankenDriver.cer"), "wb") as f:
                f.write(b"CER")
            with open(os.path.join(fd, "FrankenDriver.nvi"), "w", encoding="utf-8") as f:
                f.write('<nvi name="FrankenDriverCert"><manifest><file name="FrankenDriver.cer"/></manifest></nvi>')
            with open(os.path.join(cp, "NVCPL.nvi"), "w", encoding="utf-8") as f:
                f.write('<nvi name="Display.NVCPL"><manifest><file name="NVCPL.nvi"/></manifest></nvi>')
            with open(os.path.join(dd, "DisplayDriver.nvi"), "w", encoding="utf-8") as f:
                f.write('<nvi name="Display.Driver"><manifest><file name="${{MissingVar}}"/>'
                        '<file name="nvlddmkm.sys"/></manifest><phases><standard phase="disableNvtoppsSSDBug"/></phases></nvi>')
            with open(os.path.join(dd, "nv_dispi.inf"), "w", encoding="utf-8") as f:
                f.write("[SourceDisksFiles.amd64]\nnvlddmkm.sys = 1\n[nv_miscBase_addreg__01]\nHKR,,RM1457588,%REG_DWORD%,1\n")
            cfg_path = os.path.join(td, "setup.cfg")
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write('''<setup><install>
<sub-package name="FrankenDriverCert"/>
<sub-package name="Display.NVCPL"/>
<sub-package name="Display.Driver"><dependencies><package package="FrankenDriverCert" type="after"/><package package="FrankenDriverCert" type="requires"/></dependencies></sub-package>
</install></setup>''')

            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["signtool"], 0)):
                b.run_smoke_check(td, "signtool.exe", keep_telemetry=False)

                # Break missing requires dependency
                with open(cfg_path, "w", encoding="utf-8") as f:
                    f.write('''<setup><install>
<sub-package name="FrankenDriverCert"/>
<sub-package name="Display.NVCPL"/>
<sub-package name="Display.Driver"><dependencies><package package="MissingRequiredPkg" type="requires"/></dependencies></sub-package>
</install></setup>''')
                with self.assertRaises(RuntimeError):
                    b.run_smoke_check(td, "signtool.exe", keep_telemetry=False)

                # Restore valid setup.cfg and break RM1457588=0
                with open(cfg_path, "w", encoding="utf-8") as f:
                    f.write('''<setup><install>
<sub-package name="FrankenDriverCert"/>
<sub-package name="Display.NVCPL"/>
<sub-package name="Display.Driver"><dependencies><package package="FrankenDriverCert" type="requires"/></dependencies></sub-package>
</install></setup>''')
                with open(os.path.join(dd, "nv_dispi.inf"), "w", encoding="utf-8") as f:
                    f.write("[SourceDisksFiles.amd64]\nnvlddmkm.sys = 1\n[nv_miscBase_addreg__01]\nHKR,,RM1457588,%REG_DWORD%,0\n")
                with self.assertRaises(RuntimeError):
                    b.run_smoke_check(td, "signtool.exe", keep_telemetry=False)

                # Restore valid INF and ensure local custom packages cannot set bare="true"
                with open(os.path.join(dd, "nv_dispi.inf"), "w", encoding="utf-8") as f:
                    f.write("[SourceDisksFiles.amd64]\nnvlddmkm.sys = 1\n[nv_miscBase_addreg__01]\nHKR,,RM1457588,%REG_DWORD%,1\n")
                with open(os.path.join(fd, "FrankenDriver.nvi"), "w", encoding="utf-8") as f:
                    f.write('<nvi name="FrankenDriverCert" bare="true"><manifest><file name="FrankenDriver.cer"/></manifest></nvi>')
                with self.assertRaises(RuntimeError):
                    b.run_smoke_check(td, "signtool.exe", keep_telemetry=False)

    def test_integrate_subpackages_syncs_monotonic_cert_version_and_signs_helper(self):
        with tempfile.TemporaryDirectory() as td:
            unpack_dir = os.path.join(td, "unpack")
            nvcpl_src = os.path.join(unpack_dir, "Display.Driver", "NVCPL")
            os.makedirs(nvcpl_src, exist_ok=True)
            with zipfile.ZipFile(os.path.join(nvcpl_src, "NVCPL.appx"), "w") as zf:
                for fn in b.NVCPL_REQUIRED_FILES:
                    zf.writestr(fn, b"ok")
                zf.writestr("AppxManifest.xml", '<Package><Identity Version="8.1.970.0"/></Package>')

            cer_path = os.path.join(td, "test.cer")
            with open(cer_path, "wb") as f:
                f.write(b"CERT-BYTES-XYZ")

            signed_targets = []

            def fake_run(cmd, **kwargs):
                if cmd and cmd[0] == "signtool.exe" and "sign" in cmd:
                    signed_targets.append(cmd[-1])
                return subprocess.CompletedProcess(cmd, 0)

            helper_path = os.path.join(unpack_dir, "Display.NVCPL", "install_helper.exe")
            with mock.patch.object(b, "compile_install_helper", return_value=helper_path), \
                 mock.patch.object(b, "_verify_nvcpl_pe_imports"), \
                 mock.patch("subprocess.run", side_effect=fake_run):
                b.integrate_custom_subpackages(
                    unpack_dir,
                    REPO_DIR,
                    cer_path,
                    signtool="signtool.exe",
                    pfx_path="c.pfx",
                    pfx_pass="1234",
                    driver_version="621.40",
                )

            fd_out = b._read_xml(os.path.join(unpack_dir, "FrankenDriver", "FrankenDriver.nvi"))
            ver_el = next(el for el in fd_out.findall("./strings/string") if el.attrib.get("name") == "version")
            ver_parts = ver_el.attrib["value"].split(".")
            self.assertEqual(len(ver_parts), 4)
            self.assertTrue(all(p.isdigit() and int(p) <= 65535 for p in ver_parts))
            self.assertGreaterEqual(int(ver_parts[0]), 2026)

            # Verify compile_install_helper only invokes build_helper.bat when rebuild=True
            fake_repo = os.path.join(td, "fake_repo")
            fake_src = os.path.join(fake_repo, "src")
            out_helper_dir = os.path.join(td, "out_helper")
            os.makedirs(fake_src, exist_ok=True)
            os.makedirs(out_helper_dir, exist_ok=True)
            with open(os.path.join(REPO_DIR, "src", "install_helper.exe"), "rb") as rf:
                real_helper_bytes = rf.read()
            prebuilt_copy = os.path.join(fake_src, "install_helper.exe")
            with open(prebuilt_copy, "wb") as wf:
                wf.write(real_helper_bytes)
            c_copy = os.path.join(fake_src, "install_helper.c")
            with open(c_copy, "w", encoding="utf-8") as cf:
                cf.write("// newer mtime\n")
            with open(os.path.join(fake_src, "build_helper.bat"), "w", encoding="utf-8") as bf:
                bf.write("@echo off\n")
            os.utime(prebuilt_copy, (1000, 1000))
            os.utime(c_copy, (2000, 2000))

            bat_calls = []

            def fake_bat(cmd, **kwargs):
                bat_calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch("subprocess.run", side_effect=fake_bat):
                b.compile_install_helper(fake_repo, out_helper_dir, rebuild=False)
                self.assertEqual(bat_calls, [])
                b.compile_install_helper(fake_repo, out_helper_dir, rebuild=True)
                self.assertEqual(len(bat_calls), 1)
            nvcpl_out = b._read_xml(os.path.join(unpack_dir, "Display.NVCPL", "NVCPL.nvi"))
            cpl_ver = next(el.attrib["value"] for el in nvcpl_out.findall("./strings/string") if el.attrib.get("name") == "version")
            cpl_vtext = next(el.attrib["value"] for el in nvcpl_out.findall("./strings/string") if el.attrib.get("name") == "versionText")
            self.assertEqual(cpl_ver, "8.1.970.12140")
            self.assertEqual(cpl_vtext, "8.1.970.0")
            self.assertEqual(b._compute_nvcpl_nvi_version("8.1.969.0", "655.36"), "8.1.969.15536")
            self.assertEqual(signed_targets, [helper_path])

            # Check sign_file TSA fallback retries on primary failure
            seen_tsas = []

            def fake_tsa_run(cmd, **kwargs):
                seen_tsas.append(cmd[cmd.index("/tr") + 1])
                rc = 1 if len(seen_tsas) == 1 else 0
                return subprocess.CompletedProcess(cmd, rc, stdout="ok" if rc == 0 else "", stderr="timeout" if rc else "")

            with mock.patch("subprocess.run", side_effect=fake_tsa_run):
                b.sign_file("signtool.exe", "c.pfx", "1234", helper_path)
            self.assertEqual(seen_tsas, list(b.TIMESTAMP_URLS))

            # Check renamed Store MSIX phase is flagged by --audit suspicious phase scanner
            renamed_nvi = b.ET.fromstring(
                '<nvi name="Display.Driver"><phases>'
                '<standard phase="disableNvtoppsSSDBug"/>'
                '<exe phase="cplMsixInstall"><arg value="add-appxpackage"/></exe>'
                '</phases></nvi>'
            )
            self.assertEqual(b._find_suspicious_nvi_phases(renamed_nvi, keep_telemetry=False), ["cplMsixInstall"])

    def test_resolve_signing_certs_explicit_pfx_and_cer_flag(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as td:
            repo_dir = os.path.join(td, "repo")
            os.makedirs(os.path.join(repo_dir, "certs"), exist_ok=True)
            with open(os.path.join(repo_dir, "certs", "OpenFrankenDriver.cer"), "wb") as f:
                f.write(b"DEFAULT-CER")
            custom_pfx = os.path.join(td, "custom.pfx")
            with open(custom_pfx, "wb") as f:
                f.write(b"PFX")
            args = SimpleNamespace(pfx=custom_pfx, cer=None, pfx_pass="1234")
            with self.assertRaises(SystemExit):
                b.resolve_signing_certs(args, repo_dir)

            custom_cer = os.path.join(td, "explicit_name.cer")
            with open(custom_cer, "wb") as f:
                f.write(b"CER")
            args_explicit = SimpleNamespace(pfx=custom_pfx, cer=custom_cer, pfx_pass="1234")
            self.assertEqual(b.resolve_signing_certs(args_explicit, repo_dir), (custom_pfx, custom_cer))

    def test_profile_fallbacks_quoted_hwid_and_global_rm_zero(self):
        inf_text = (
            "[Version]\r\nSignature = \"$WINDOWS NT$\"\r\n\r\n"
            "[Manufacturer]\r\n%NVIDIA_A% = NVIDIA_Devices, NTamd64.10.0...17134\r\n\r\n"
            "[NVIDIA_Devices.NTamd64.10.0...17134]\r\n"
            "%D1% = SecAmp, \"PCI\\VEN_10DE&DEV_2204\"\r\n\r\n"
            "[SecAmp]\r\nAddReg = nv_miscBase_addreg__01\r\n\r\n"
            "[nv_miscBase_addreg__01]\r\nHKR,,\"RM1457588\",%REG_DWORD%,0\r\n\r\n"
            "[nv_unreferenced_addreg]\r\nHKR,,\"RM1457588\",%REG_DWORD%,0\r\n\r\n"
            "[Strings]\r\nD1 = \"RTX 3090\"\r\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p_inf = os.path.join(td, "nv_dispi.inf")
            with open(p_inf, "w", encoding="utf-8", newline="") as f:
                f.write(inf_text)
            p_db = os.path.join(td, "devices.json")
            with open(p_db, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {
                            "ampere_geforce": ["PCI\\VEN_10DE&DEV_2204"],
                            "ampere_workstation": ["PCI\\VEN_10DE&DEV_DEAD"],
                            "legacy_vanished": ["PCI\\VEN_10DE&DEV_BEEF"],
                        },
                        "profile_fallbacks": {"ampere_workstation": "ampere_geforce"},
                        "devices": [
                            {"hwid": "PCI\\VEN_10DE&DEV_24B8&SUBSYS_000010DE", "name": "RTX A3000", "profile": "ampere_workstation"},
                            {"hwid": "PCI\\VEN_10DE&DEV_1E93", "name": "RTX 2080S", "profile": "legacy_vanished"},
                        ],
                    },
                    f,
                )
            with self.assertRaises(RuntimeError):
                inj.inject(p_inf, db_path=p_db, strict_profiles=True)

            inj.inject(p_inf, db_path=p_db, strict_profiles=False)
            out_txt, _ = inj.read_inf_text(p_inf)
            self.assertIn("NVIDIA_DEV.24B8.0000.10DE", out_txt)
            self.assertNotIn("NVIDIA_DEV.1E93", out_txt)
            self.assertNotIn(",%REG_DWORD%,0", out_txt)
            self.assertIn('HKR,,"RM1457588",%REG_DWORD%,1', out_txt)

    def test_nvcpl_source_dir_and_installer_autodetect_and_nvi_invariants(self):
        with tempfile.TemporaryDirectory() as td:
            src_dir = os.path.join(td, "custom_nvcpl")
            out_dir = os.path.join(td, "out_nvcpl")
            os.makedirs(src_dir, exist_ok=True)
            os.makedirs(out_dir, exist_ok=True)
            for fn in b.NVCPL_REQUIRED_FILES:
                with open(os.path.join(src_dir, fn), "wb") as f:
                    f.write(b"ok")
            ver = b._extract_nvcpl_payload(os.path.join(td, "missing_stock"), out_dir, b.NVCPL_REQUIRED_FILES, custom_source=src_dir)
            self.assertIsNone(ver)
            for fn in b.NVCPL_REQUIRED_FILES:
                self.assertTrue(os.path.isfile(os.path.join(out_dir, fn)))

            # Relaxed installer finder ignores desktop-win10-win11 rigidity
            fake_repo = os.path.join(td, "repo_scan")
            os.makedirs(fake_repo, exist_ok=True)
            for name in ("OpenFrankenDriver_621.40_WHQL.exe", "630.15-win11-dch-whql.exe", "625.10-whql.exe"):
                with open(os.path.join(fake_repo, name), "wb") as f:
                    f.write(b"MZ")
            with mock.patch("os.getcwd", return_value=fake_repo):
                found = b._find_official_installer(fake_repo)
            self.assertEqual(os.path.basename(found), "630.15-win11-dch-whql.exe")

            # _verify_display_driver_nvi_invariants catches wrapped !isDeclarative & missing onError="ignore"
            bad_if_nvi = b.ET.fromstring(
                '<nvi name="Display.Driver"><phases>'
                '<standard phase="disableNvtoppsSSDBug"/>'
                '<if filter="!isDeclarative"><exe phase="removeStoreCPLApp" onError="ignore"/></if>'
                '</phases></nvi>'
            )
            with self.assertRaises(RuntimeError):
                b._verify_display_driver_nvi_invariants(bad_if_nvi, keep_telemetry=False)

            bad_err_nvi = b.ET.fromstring(
                '<nvi name="Display.Driver"><phases>'
                '<standard phase="disableNvtoppsSSDBug"/>'
                '<exe phase="removeStoreCPLApp"/>'
                '</phases></nvi>'
            )
            with self.assertRaises(RuntimeError):
                b._verify_display_driver_nvi_invariants(bad_err_nvi, keep_telemetry=False)

    def test_stage_fixes_host_dll_filter_versions_delreg_and_audit_parity(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. _is_host_system_dll rejects nv* and vulkan/opencl even when present in System32
            fake_sys32 = os.path.join(td, "System32")
            os.makedirs(fake_sys32, exist_ok=True)
            for fn in ("kernel32.dll", "nvapi64.dll", "vulkan-1.dll", "opencl.dll", "vcruntime140.dll"):
                with open(os.path.join(fake_sys32, fn), "wb") as f:
                    f.write(b"MZ")
            self.assertTrue(b._is_host_system_dll(fake_sys32, "kernel32.dll"))
            self.assertFalse(b._is_host_system_dll(fake_sys32, "nvapi64.dll"))
            self.assertFalse(b._is_host_system_dll(fake_sys32, "vulkan-1.dll"))
            self.assertFalse(b._is_host_system_dll(fake_sys32, "opencl.dll"))
            self.assertFalse(b._is_host_system_dll(fake_sys32, "vcruntime140.dll"))

            # 2. verify_cer_in_root_store exits on both code 2 and unexpected PowerShell error (code 1)
            for rc in (2, 1):
                with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["powershell"], rc, stderr="err")):
                    with self.assertRaises(SystemExit):
                        b.verify_cer_in_root_store(os.path.join(td, "missing.cer"))

            # 3. _compute_cert_nvi_version monotonic across chronological builds inside dotted u16 fields
            v_old = b._compute_cert_nvi_version("621.40", now=b.datetime(2026, 12, 1, 12, 0, 0))
            v_mid = b._compute_cert_nvi_version("625.10", now=b.datetime(2026, 12, 1, 12, 5, 0))
            v_new = b._compute_cert_nvi_version("625.10", now=b.datetime(2027, 1, 5, 12, 0, 0))
            self.assertGreater(tuple(int(x) for x in v_mid.split(".")), tuple(int(x) for x in v_old.split(".")))
            self.assertGreater(tuple(int(x) for x in v_new.split(".")), tuple(int(x) for x in v_mid.split(".")))

            # 4. integrate_custom_subpackages bumps NVCPL.nvi version even when --nvcpl-source <dir> yields None
            unpack_dir = os.path.join(td, "unpack_dir_src")
            src_cpl = os.path.join(td, "loose_cpl")
            os.makedirs(unpack_dir, exist_ok=True)
            os.makedirs(src_cpl, exist_ok=True)
            for fn in b.NVCPL_REQUIRED_FILES:
                with open(os.path.join(src_cpl, fn), "wb") as f:
                    f.write(b"ok")
            cer_p = os.path.join(td, "t.cer")
            with open(cer_p, "wb") as f:
                f.write(b"CER")
            with mock.patch.object(b, "compile_install_helper", return_value=os.path.join(unpack_dir, "Display.NVCPL", "install_helper.exe")), \
                 mock.patch.object(b, "_verify_nvcpl_pe_imports"), \
                 mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["signtool"], 0)):
                b.integrate_custom_subpackages(
                    unpack_dir,
                    REPO_DIR,
                    cer_p,
                    driver_version="625.10",
                    nvcpl_source=src_cpl,
                )
            cpl_nvi = b._read_xml(os.path.join(unpack_dir, "Display.NVCPL", "NVCPL.nvi"))
            cpl_ver = next(s.attrib["value"] for s in cpl_nvi.findall("./strings/string") if s.attrib.get("name") == "version")
            self.assertTrue(cpl_ver.endswith(".12510"), f"Expected .12510 bump from template, got {cpl_ver}")

            # 5. generate_security_catalog rejects unknown compressed .bi_
            cat_dd = os.path.join(td, "cat_test", "Display.Driver")
            os.makedirs(cat_dd, exist_ok=True)
            with open(os.path.join(cat_dd, "gsp_test.bi_"), "wb") as f:
                f.write(b"x")
            with self.assertRaises(RuntimeError):
                b.generate_security_catalog(os.path.join(td, "cat_test"), "makecat.exe", "signtool.exe", "c.pfx", "1234")

            # 6. _unwrap_matching_if preserves sibling phase & invariant allows non-CPL appx phase
            dd_nvi_dir = os.path.join(td, "nvi_if_test", "Display.Driver")
            os.makedirs(dd_nvi_dir, exist_ok=True)
            with open(os.path.join(dd_nvi_dir, "DisplayDriver.nvi"), "w", encoding="utf-8") as f:
                f.write(
                    '<nvi name="Display.Driver"><strings>'
                    '<string name="serviceHiveRegistryPath" value="HKLM\\S"/>'
                    '<string name="DisplayContainerServiceName" value="NVDisplay.ContainerLocalSystem"/>'
                    '</strings><phases>'
                    '<if filter="!isDeclarative">'
                    '<exe phase="removeStoreCPLApp" name="powershell.exe"/>'
                    '<exe phase="keepOnlyNonDchOther" name="other.exe"/>'
                    '</if>'
                    '<exe phase="checkWslAppx" name="wsl.exe"/>'
                    '</phases></nvi>'
                )
            b.patch_display_driver_nvi(os.path.join(td, "nvi_if_test"), keep_telemetry=False)
            dd_out = b._read_xml(os.path.join(dd_nvi_dir, "DisplayDriver.nvi"))
            self.assertEqual(len(dd_out.findall(".//phases/if[@filter='!isDeclarative']/exe[@phase='keepOnlyNonDchOther']")), 1)
            b._verify_display_driver_nvi_invariants(dd_out, keep_telemetry=False)

            # 7. DelReg target detection by directive + global RM1457588=0 rewrite in non-*addreg* section
            delreg_dd = os.path.join(td, "delreg_dd")
            os.makedirs(delreg_dd, exist_ok=True)
            p_inf = os.path.join(delreg_dd, "nv_dispi.inf")
            p_db = os.path.join(td, "db.json")
            with open(p_db, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {"ampere_geforce": ["PCI\\VEN_10DE&DEV_2204"]},
                        "devices": [{"hwid": "PCI\\VEN_10DE&DEV_2520&SUBSYS_000010DE", "name": "RTX 3060", "profile": "ampere_geforce"}],
                    },
                    f,
                )
            with open(p_inf, "w", encoding="utf-8") as f:
                f.write(
                    "[Manufacturer]\n"
                    "%NVIDIA_A% = NVIDIA_Devices,NTamd64.10.0...17134\n"
                    "[NVIDIA_Devices.NTamd64.10.0...17134]\n"
                    "%S% = Section001, PCI\\VEN_10DE&DEV_2204\n"
                    "[Section001]\n"
                    "AddReg = nv_miscBase_addreg__01\n"
                    "DelReg = nv_cleanup_regs\n"
                    "[nv_miscBase_addreg__01]\n"
                    "HKR,,RM1457588,%REG_DWORD%,1\n"
                    "[nv_extra_tweak_section]\n"
                    "HKR,,RM1457588,%REG_DWORD%,0\n"
                    "[nv_cleanup_regs]\n"
                    "HKR,,RM1457588\n"
                    'HKR,"Parameters\\Global\\Startup\\RemoveControlPanelClient"\n'
                    "[SourceDisksFiles.amd64]\n"
                    "[Strings]\n"
                    'S = "RTX 3090"\n'
                )
            inj.inject(p_inf, db_path=p_db, strip_nvpcf=True, strip_ppc=True, strip_wsl=True)
            inf_after, _ = inj.read_inf_text(p_inf)
            self.assertNotIn(",%REG_DWORD%,0", inf_after)
            b._verify_inf_consistency(delreg_dd, inf_after, slim=True, keep_oem_infs=False, keep_wsl=False)

            # 8. Bundle arch regex keeps firmware_x64.appx (contains 'arm' substring) and skips NVCPL_arm64.appx
            bundle_p = os.path.join(td, "fw.msixbundle")
            out_fw = os.path.join(td, "out_fw")
            os.makedirs(out_fw, exist_ok=True)
            appx_buf = io.BytesIO()
            with zipfile.ZipFile(appx_buf, "w") as inner:
                for fn in b.NVCPL_REQUIRED_FILES:
                    inner.writestr(fn, b"ok")
                inner.writestr("AppxManifest.xml", '<Package><Identity Version="8.1.971.0"/></Package>')
            with zipfile.ZipFile(bundle_p, "w") as bzf:
                bzf.writestr("NVCPL_arm64.appx", b"bad")
                bzf.writestr("firmware_x64.appx", appx_buf.getvalue())
            fw_ver = b._extract_nvcpl_payload(os.path.join(td, "none"), out_fw, b.NVCPL_REQUIRED_FILES, custom_source=bundle_p)
            self.assertEqual(fw_ver, "8.1.971.0")

            # 9. audit_nvidia_package respects strict_profiles=False parity and known_driver_files CopyINF
            audit_work = os.path.join(td, "audit_work")
            os.makedirs(audit_work, exist_ok=True)
            audit_sub = os.path.join(audit_work, "audit_temp")
            listing_out = (
                "2026-12-01 12:00:00 .....        100 setup.cfg\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\DisplayDriver.nvi\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\nv_dispi.inf\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\nvxdapix.dll\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\nvpcf.inf\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\NVCPL\\NVCPL.appx\n"
            )

            def fake_audit_check_output(cmd, **kwargs):
                return listing_out

            def fake_audit_run(cmd, **kwargs):
                os.makedirs(os.path.join(audit_sub, "Display.Driver", "NVCPL"), exist_ok=True)
                with open(os.path.join(audit_sub, "setup.cfg"), "w", encoding="utf-8") as cf:
                    cf.write('<setup version="625.10"><install><sub-package name="Display.Driver"/></install></setup>')
                with open(os.path.join(audit_sub, "Display.Driver", "DisplayDriver.nvi"), "w", encoding="utf-8") as nf:
                    nf.write(
                        '<nvi name="Display.Driver"><strings>'
                        '<string name="serviceHiveRegistryPath" value="HKLM\\S"/>'
                        '<string name="DisplayContainerServiceName" value="NVDisplay.ContainerLocalSystem"/>'
                        '</strings><phases><custom phase="removeCPLInstallData"/><exe phase="cplAppxPackageInstall"/><custom phase="NGXUpdater"/></phases></nvi>'
                    )
                with open(os.path.join(audit_sub, "Display.Driver", "nvxdapix.dll"), "wb") as xf:
                    xf.write(b"RemoveControlPanelClient\x00EnableNvcplUIOnDCH")
                with open(os.path.join(audit_sub, "Display.Driver", "nv_dispi.inf"), "w", encoding="utf-8") as inf_f:
                    inf_f.write(
                        "[Manufacturer]\n"
                        "%NVIDIA_A% = NVIDIA_Devices,NTamd64.10.0...17134\n"
                        "[NVIDIA_Devices.NTamd64.10.0...17134]\n"
                        "%S% = Section001, PCI\\VEN_10DE&DEV_2204\n"
                        "[Section001]\n"
                        "AddReg = nv_miscBase_addreg__01\n"
                        "CopyINF = nvpcf.inf\n"
                        "[nv_miscBase_addreg__01]\n"
                        "HKR,,RM1457588,%REG_DWORD%,1\n"
                        "[SourceDisksFiles.amd64]\n"
                        "[Strings]\n"
                        'S = "RTX 3090"\n'
                    )
                with zipfile.ZipFile(os.path.join(audit_sub, "Display.Driver", "NVCPL", "NVCPL.appx"), "w") as zf:
                    for fn in b.NVCPL_REQUIRED_FILES:
                        zf.writestr(fn, b"ok")
                    zf.writestr("AppxManifest.xml", '<Package><Identity Version="8.1.970.0"/></Package>')
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch.object(b, "extract_clean_sfx_stub"), \
                 mock.patch.object(b, "_verify_nvcpl_pe_imports"), \
                 mock.patch("subprocess.check_output", side_effect=fake_audit_check_output), \
                 mock.patch("subprocess.run", side_effect=fake_audit_run):
                # Runs with strict_profiles=False parity (doesn't abort on missing legacy profiles in minimal INF)
                # and verifies CopyINF=aux_shared.inf passes in slim=False via known_driver_files
                b.audit_nvidia_package(
                    os.path.join(td, "625.10-whql.exe"),
                    "7z.exe",
                    REPO_DIR,
                    audit_work,
                    slim=False,
                    keep_oem_infs=False,
                    strict_profiles=False,
                )

    def test_full_mode_sibling_copyinf_setup_cfg_manifest_and_postpatch_msvcrt(self):
        with tempfile.TemporaryDirectory() as td:
            unpack_dir = os.path.join(td, "unpack")
            dd = os.path.join(unpack_dir, "Display.Driver")
            fd = os.path.join(unpack_dir, "FrankenDriver")
            cp = os.path.join(unpack_dir, "Display.NVCPL")
            ppc = os.path.join(unpack_dir, "PPC")
            eula_dir = os.path.join(unpack_dir, "NvApp", "Unified_EULA")
            for d in (dd, fd, cp, ppc, eula_dir):
                os.makedirs(d, exist_ok=True)
            for p, data in (
                (os.path.join(unpack_dir, "setup.exe"), b"MZ"),
                (os.path.join(eula_dir, "EULA_DD_NvApp_en-US.html"), b"<html>ok</html>"),
                (os.path.join(ppc, "nvppc.inf"), b"[Version]\n"),
                (os.path.join(dd, "nv_disp.cat"), b"CAT"),
                (os.path.join(dd, "nvlddmkm.sys"), b"SYS"),
                (os.path.join(fd, "FrankenDriver.cer"), b"CER"),
                (os.path.join(fd, "FrankenDriver.nvi"), b'<nvi name="FrankenDriverCert"><manifest><file name="FrankenDriver.cer"/></manifest></nvi>'),
                (os.path.join(cp, "NVCPL.nvi"), b'<nvi name="Display.NVCPL"><manifest><file name="NVCPL.nvi"/></manifest></nvi>'),
                (
                    os.path.join(dd, "DisplayDriver.nvi"),
                    b'<nvi name="Display.Driver"><manifest><file name="nvlddmkm.sys"/></manifest>'
                    b'<phases><standard phase="disableNvtoppsSSDBug"/></phases></nvi>',
                ),
            ):
                with open(p, "wb") as f:
                    f.write(data)
            with open(os.path.join(dd, "nv_dispi.inf"), "w", encoding="utf-8") as f:
                f.write(
                    "[Section001]\n"
                    "CopyINF = nvppc.inf\n"
                    "[SourceDisksFiles.amd64]\n"
                    "nvlddmkm.sys = 1\n"
                    "[nv_miscBase_addreg__01]\n"
                    "HKR,,RM1457588,%REG_DWORD%,1\n"
                )
            cfg_p = os.path.join(unpack_dir, "setup.cfg")
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write(
                    '<setup><strings><string name="EulaHtmlFile" value="NvApp\\Unified_EULA\\EULA_DD_NvApp_${{LocaleName}}.html"/></strings>'
                    '<manifest><file name="setup.exe"/><file name="${{EulaHtmlFile}}"/></manifest>'
                    '<install><sub-package name="FrankenDriverCert"/><sub-package name="Display.NVCPL"/>'
                    '<sub-package name="Display.Driver"><dependencies><package package="FrankenDriverCert" type="requires"/></dependencies></sub-package>'
                    "</install></setup>"
                )

            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["signtool"], 0)):
                # FULL mode passes when nvppc.inf lives in sibling PPC\ directory
                b.run_smoke_check(unpack_dir, "signtool.exe", keep_telemetry=False, slim=False, keep_oem_infs=False)
                # Removing EULA file referenced via ${{EulaHtmlFile}} in setup.cfg must fail smoke check
                os.remove(os.path.join(eula_dir, "EULA_DD_NvApp_en-US.html"))
                with self.assertRaises(RuntimeError):
                    b.run_smoke_check(unpack_dir, "signtool.exe", keep_telemetry=False, slim=False, keep_oem_infs=False)

            # Audit --full sees sibling PPC\nvppc.inf and evaluates allow_msvcrt against post-patch setup.cfg
            audit_work = os.path.join(td, "audit_full_work")
            audit_sub = os.path.join(audit_work, "audit_temp")
            os.makedirs(audit_work, exist_ok=True)
            listing_out = (
                "2026-12-01 12:00:00 .....        100 setup.cfg\n"
                "2026-12-01 12:00:00 .....        100 PPC\\nvppc.inf\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\DisplayDriver.nvi\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\nv_dispi.inf\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\nvxdapix.dll\n"
                "2026-12-01 12:00:00 .....        100 Display.Driver\\NVCPL\\NVCPL.appx\n"
            )

            def fake_run(cmd, **kwargs):
                os.makedirs(os.path.join(audit_sub, "Display.Driver", "NVCPL"), exist_ok=True)
                with open(os.path.join(audit_sub, "setup.cfg"), "w", encoding="utf-8") as cf:
                    cf.write(
                        '<setup version="625.10"><install>'
                        '<sub-package name="Display.Driver"/>'
                        '<sub-package name="MSVCRuntime"><properties><bool name="IsNvAppComponent" value="true"/></properties></sub-package>'
                        "</install></setup>"
                    )
                with open(os.path.join(audit_sub, "Display.Driver", "DisplayDriver.nvi"), "w", encoding="utf-8") as nf:
                    nf.write(
                        '<nvi name="Display.Driver"><strings>'
                        '<string name="serviceHiveRegistryPath" value="HKLM\\S"/>'
                        '<string name="DisplayContainerServiceName" value="NVDisplay.ContainerLocalSystem"/>'
                        "</strings><phases><custom phase=\"removeCPLInstallData\"/><exe phase=\"cplAppxPackageInstall\"/><custom phase=\"NGXUpdater\"/></phases></nvi>"
                    )
                with open(os.path.join(audit_sub, "Display.Driver", "nvxdapix.dll"), "wb") as xf:
                    xf.write(b"RemoveControlPanelClient\x00EnableNvcplUIOnDCH")
                with open(os.path.join(audit_sub, "Display.Driver", "nv_dispi.inf"), "w", encoding="utf-8") as inf_f:
                    inf_f.write(
                        "[Manufacturer]\n%NVIDIA_A% = NVIDIA_Devices,NTamd64.10.0...17134\n"
                        "[NVIDIA_Devices.NTamd64.10.0...17134]\n%S% = Section001, PCI\\VEN_10DE&DEV_2204\n"
                        "[Section001]\nAddReg = nv_miscBase_addreg__01\nCopyINF = nvppc.inf\n"
                        "[nv_miscBase_addreg__01]\nHKR,,RM1457588,%REG_DWORD%,1\n"
                        "[SourceDisksFiles.amd64]\n[Strings]\nS = \"RTX 3090\"\n"
                    )
                with zipfile.ZipFile(os.path.join(audit_sub, "Display.Driver", "NVCPL", "NVCPL.appx"), "w") as zf:
                    for fn in b.NVCPL_REQUIRED_FILES:
                        zf.writestr(fn, b"ok")
                    zf.writestr("AppxManifest.xml", '<Package><Identity Version="8.1.970.0"/></Package>')
                return subprocess.CompletedProcess(cmd, 0)

            seen_allow_msvcrt = []

            def record_pe_check(_dir, allow_msvcrt=True):
                seen_allow_msvcrt.append(allow_msvcrt)

            with mock.patch.object(b, "extract_clean_sfx_stub"), \
                 mock.patch.object(b, "_verify_nvcpl_pe_imports", side_effect=record_pe_check), \
                 mock.patch("subprocess.check_output", return_value=listing_out), \
                 mock.patch("subprocess.run", side_effect=fake_run):
                b.audit_nvidia_package(
                    os.path.join(td, "625.10-whql.exe"),
                    "7z.exe",
                    REPO_DIR,
                    audit_work,
                    slim=False,
                    keep_oem_infs=False,
                )
                b.audit_nvidia_package(
                    os.path.join(td, "625.10-whql.exe"),
                    "7z.exe",
                    REPO_DIR,
                    audit_work,
                    slim=True,
                    keep_oem_infs=False,
                )
            self.assertEqual(seen_allow_msvcrt, [True, False])

    def test_inject_strip_wsl_split_copyfiles_and_non_addreg_section(self):
        inf_text = (
            "[Manufacturer]\n"
            "%A% = Tbl,NTamd64.10.0...17134\n"
            "[Tbl.NTamd64.10.0...17134]\n"
            "%S% = SecInstall, PCI\\VEN_10DE&DEV_2204\n"
            "[SecInstall]\n"
            "AddReg = nv_custom_install_tweaks\n"
            "DelReg = nv_cleanup\n"
            "CopyFiles = custom_mix_sec, wsl_only_files\n"
            "[DestinationDirs]\n"
            "custom_mix_sec = 11\n"
            "wsl_only_files = 11\n"
            "[custom_mix_sec]\n"
            "libcuda.so,,,0x00004000\n"
            "[custom_mix_sec]\n"
            "nvapi64.dll,,,0x00004000\n"
            "[wsl_only_files]\n"
            "nvidia-smi,,,0x00004000\n"
            "[nv_custom_install_tweaks]\n"
            "HKR,,RM1457588,%REG_DWORD%,1\n"
            'HKR,,UserModeDriverNameWsl,%REG_MULTI_SZ%,"libcuda.so"\n'
            "[nv_cleanup]\n"
            "HKR,,UserModeDriverNameWsl\n"
            "[SourceDisksFiles.amd64]\n"
            "nvapi64.dll = 1\n"
            "libcuda.so = 1\n"
            "[Strings]\n"
            'S = "RTX 3090"\n'
        )
        with tempfile.TemporaryDirectory() as td:
            p_inf = os.path.join(td, "nv_dispi.inf")
            p_db = os.path.join(td, "devices.json")
            with open(p_inf, "w", encoding="utf-8") as f:
                f.write(inf_text)
            with open(p_db, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "profiles": {"ampere_geforce": ["PCI\\VEN_10DE&DEV_2204"]},
                        "devices": [{"hwid": "PCI\\VEN_10DE&DEV_2520&SUBSYS_000010DE", "name": "RTX 3060", "profile": "ampere_geforce"}],
                    },
                    f,
                )
            inj.inject(p_inf, db_path=p_db, strip_wsl=True)
            out_txt, _ = inj.read_inf_text(p_inf)
            self.assertIn("nvapi64.dll,,,0x00004000", out_txt)
            self.assertNotIn("libcuda.so", out_txt)
            self.assertNotIn("wsl_only_files", out_txt)
            self.assertIn("[nv_cleanup]\nHKR,,UserModeDriverNameWsl", out_txt.replace("\r\n", "\n"))
            self.assertNotIn('HKR,,UserModeDriverNameWsl,%REG_MULTI_SZ%', out_txt)

    def test_cpl_uninstall_arg_and_invariant_enforcement(self):
        with tempfile.TemporaryDirectory() as td:
            dd = os.path.join(td, "Display.Driver")
            os.makedirs(dd, exist_ok=True)
            nvi_p = os.path.join(dd, "DisplayDriver.nvi")
            with open(nvi_p, "w", encoding="utf-8") as f:
                f.write(
                    '<nvi name="Display.Driver"><strings>'
                    '<string name="serviceHiveRegistryPath" value="HKLM\\S"/>'
                    '<string name="DisplayContainerServiceName" value="NVDisplay.ContainerLocalSystem"/>'
                    '<string name="cplStoreAppUninstallArg" value="Remove-AppxProvisionedPackage -Online -ErrorAction Stop"/>'
                    "</strings><phases><exe phase=\"removeStoreCPLApp\"/></phases></nvi>"
                )
            with self.assertRaises(RuntimeError):
                b._verify_display_driver_nvi_invariants(b._read_xml(nvi_p), keep_telemetry=False)
            b.patch_display_driver_nvi(td, keep_telemetry=False)
            patched = b._read_xml(nvi_p)
            b._verify_display_driver_nvi_invariants(patched, keep_telemetry=False)
            arg_val = next(s.attrib["value"] for s in patched.findall("./strings/string") if s.attrib.get("name") == "cplStoreAppUninstallArg")
            self.assertIn("-ErrorAction SilentlyContinue", arg_val)
            self.assertNotIn("-ErrorAction Stop", arg_val)

    def test_catalog_discovery_datadriven_nvapp_trim_and_audit_manifest_gate(self):
        with tempfile.TemporaryDirectory() as td:
            dd = os.path.join(td, "Display.Driver")
            os.makedirs(dd, exist_ok=True)
            inf_p = os.path.join(dd, "nv_dispi.inf")
            with open(inf_p, "w", encoding="utf-8") as f:
                f.write("[Version]\nSignature = \"$WINDOWS NT$\"\nCatalogFile = custom_nv.cat\n")
            self.assertEqual(b._resolve_catalog_filename(dd), "custom_nv.cat")

            for sub in ("NvApp/CustomLegal", "NvApp/cef", "FutureUnknownPkg"):
                os.makedirs(os.path.join(td, sub), exist_ok=True)
            with open(os.path.join(td, "FutureUnknownPkg", "Pkg.nvi"), "w", encoding="utf-8") as f:
                f.write('<nvi name="FutureUnknownPkg"/>')
            with open(os.path.join(td, "NvApp", "CustomLegal", "Terms_en-US.htm"), "w", encoding="utf-8") as f:
                f.write("legal")
            with open(os.path.join(td, "NvApp", "NewConsent_ru-RU.txt"), "w", encoding="utf-8") as f:
                f.write("consent")
            with open(os.path.join(td, "NvApp", "cef", "libcef.dll"), "w", encoding="utf-8") as f:
                f.write("bloat")
            with open(os.path.join(td, "setup.cfg"), "w", encoding="utf-8") as f:
                f.write(
                    '''<?xml version="1.0" encoding="utf-8"?>
<setup>
  <strings>
    <string name="CustomTerms" value="NvApp\\CustomLegal\\Terms_${{LocaleName}}.htm"/>
    <string name="CustomConsent" value="NvApp\\NewConsent_${{LocaleName}}.txt"/>
  </strings>
  <install><sub-package name="Display.Driver"/></install>
  <manifest><file name="${{CustomTerms}}"/><file name="${{CustomConsent}}"/></manifest>
</setup>'''
                )
            b.apply_slim_trim(td)
            self.assertFalse(os.path.exists(os.path.join(td, "FutureUnknownPkg")))
            self.assertFalse(os.path.exists(os.path.join(td, "NvApp", "cef")))
            self.assertTrue(os.path.isfile(os.path.join(td, "NvApp", "CustomLegal", "Terms_en-US.htm")))
            self.assertTrue(os.path.isfile(os.path.join(td, "NvApp", "NewConsent_ru-RU.txt")))

            # _verify_setup_cfg_manifests catches missing files against simulated archive set too
            cfg_root = b._read_xml(os.path.join(td, "setup.cfg"))
            b._verify_setup_cfg_manifests(
                cfg_root,
                td,
                available_files={"nvapp\\customlegal\\terms_en-us.htm", "nvapp\\newconsent_en-us.txt"},
            )
            with self.assertRaises(RuntimeError):
                b._verify_setup_cfg_manifests(cfg_root, td, available_files={"nvapp\\newconsent_en-us.txt"})


if __name__ == "__main__":
    unittest.main()
