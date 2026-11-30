import hashlib
import io
import json
import os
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
        profiles, devices = inj._load_device_db(db_path)
        self.assertGreaterEqual(len(profiles), 10)
        self.assertGreaterEqual(len(devices), 70)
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
AddReg = nv_miscBase_addreg__01

[nv_libcuda_copyfiles]
libcuda.so,,,0x00004000

[nv_system32_RS_copyfiles__01]
nvwgf2umx.dll,,,
libcuda.so,,,
nvidia-smi.exe,,,

[nv_miscBase_addreg__01]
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
            out_txt, _ = inj.read_inf_text(p_inf)
            self.assertIn("nv_other.inf", out_txt)
            self.assertIn("NVPPC = \"keep me in Strings nvppc.inf\"", out_txt)
            self.assertIn("HKR,,RM1457588,%REG_DWORD%,1", out_txt)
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
  <manifest><file sizeKB="10" name="NVCPL\\foo.appx"/><file name="nvlddmkm.sys"/></manifest>
  <phases>
    <custom action="removeCPLInstallData" phase="removeCPLInstallData" when="install"/>
    <if filter="minRS1"><exe when="install" phase="cplAppxPackageInstall"><arg value="x"/></exe></if>
    <exe when="install" phase="removeUserInstalledNVCPLAppx"><arg value="y"/></exe>
    <custom phase="NGXUpdater" action="invokeNGXUpdater" when="install"/>
  </phases>
</nvi>'''
                )

            b.patch_display_driver_nvi(td, keep_telemetry=False)
            b.patch_display_driver_nvi(td, keep_telemetry=False)
            root_nvi = b._read_xml(nvi_path)
            phases = {e.attrib.get("phase") for e in root_nvi.findall(".//phases//*") if "phase" in e.attrib}
            self.assertIn("disableNvtoppsSSDBug", phases)
            self.assertFalse(phases & {"removeCPLInstallData", "cplAppxPackageInstall", "removeUserInstalledNVCPLAppx", "NGXUpdater"})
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
    <sub-package name="KeepPkg"><dependencies><package package="FutureNvAppBloat" type="after"/></dependencies></sub-package>
  </install>
  <manifest><file name="NVI2/presentations.cfg"/><file name="setup.exe"/></manifest>
</setup>'''
                )
            b.update_setup_cfg(td, slim=True, disable_presentations=True)
            root_cfg = b._read_xml(cfg_path)
            sp_names = [sp.attrib["name"] for sp in root_cfg.findall("./install/sub-package")]
            self.assertEqual(sp_names, ["FrankenDriverCert", "Display.NVCPL", "Display.Driver", "KeepPkg"])
            self.assertFalse(root_cfg.findall(".//include"))
            self.assertEqual([el.attrib["name"] for el in root_cfg.findall(".//manifest/file")], ["setup.exe"])
            self.assertFalse(root_cfg.findall("./install/sub-package[@name='KeepPkg']/dependencies/package"))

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
                for fn in ("nvcplui.exe", "nvcpluir.dll", "nvImage.dll", "NvGpuUtilization.exe", "EULA.txt"):
                    zf.writestr(fn, b"ok")
                zf.writestr("AppxManifest.xml", '<Package><Identity Name="NVIDIACorp.NVIDIAControlPanel" Version="8.1.999.0"/></Package>')

            inner_x86 = io.BytesIO()
            with zipfile.ZipFile(inner_x86, "w") as zf:
                zf.writestr("dummy.txt", b"x86")

            with zipfile.ZipFile(os.path.join(src_dir, "NVIDIAControlPanel.msixbundle"), "w") as zf:
                zf.writestr("NVCPL_x86.msix", inner_x86.getvalue())
                zf.writestr("NVCPL_x64.msix", inner_x64.getvalue())

            ver = b._extract_nvcpl_payload(src_dir, out_dir, ["nvcplui.exe", "nvcpluir.dll", "nvImage.dll", "NvGpuUtilization.exe", "EULA.txt"])
            self.assertEqual(ver, "8.1.999.0")
            self.assertTrue(os.path.isfile(os.path.join(out_dir, "nvcplui.exe")))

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

    def test_extract_clean_sfx_stub_synthetic_pe32(self):
        with tempfile.TemporaryDirectory() as td:
            stub_pe = bytearray(0x200)
            struct.pack_into("<I", stub_pe, 0x3C, 0x80)
            struct.pack_into("<H", stub_pe, 0x80 + 24, 0x10B)  # PE32
            sec_off = 0x80 + 24 + 96 + 4 * 8
            struct.pack_into("<II", stub_pe, sec_off, 0x1234, 0x5678)
            cfg = b";!@Install@!UTF-8!\nRunProgram=\"setup.exe\"\n;!@InstallEnd@!"
            payload = b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64
            orig_exe = os.path.join(td, "nvidia.exe")
            with open(orig_exe, "wb") as f:
                f.write(stub_pe + cfg + payload)

            # Force fallback path verification if pefile skips non-section synthetic PE
            old_pefile = b.pefile
            b.pefile = None
            try:
                out = b.extract_clean_sfx_stub(orig_exe)
            finally:
                b.pefile = old_pefile

            va, sz = struct.unpack_from("<II", out, sec_off)
            self.assertEqual((va, sz), (0, 0))
            self.assertIn(b";!@Install@!UTF-8!", out)

            # Unsupported PE magic in fallback must fail loudly
            struct.pack_into("<H", stub_pe, 0x80 + 24, 0xDEAD)
            bad_exe = os.path.join(td, "bad_magic.exe")
            with open(bad_exe, "wb") as f:
                f.write(stub_pe + cfg + payload)
            b.pefile = None
            try:
                with self.assertRaises(RuntimeError):
                    b.extract_clean_sfx_stub(bad_exe)
            finally:
                b.pefile = old_pefile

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

    def test_nvi_templates_contracts(self):
        nvcpl_nvi = b._read_xml(os.path.join(REPO_DIR, "src", "NVCPL.nvi"))
        with open(os.path.join(REPO_DIR, "src", "NVCPL.nvi"), encoding="utf-8") as f:
            raw_nvcpl = f.read()
        self.assertNotIn('"HKLM\\', raw_nvcpl)
        deps = {(d.attrib.get("package"), d.attrib.get("type")) for d in nvcpl_nvi.findall("./dependencies/package")}
        self.assertIn(("Display.Driver", "requires"), deps)
        manifest_names = {el.attrib.get("name") for el in nvcpl_nvi.findall("./manifest/file")}
        self.assertTrue({"NVCPL.nvi", "install_helper.exe", "nvcplui.exe", "EULA.txt"}.issubset(manifest_names))

        fd_nvi = b._read_xml(os.path.join(REPO_DIR, "src", "FrankenDriver.nvi"))
        self.assertEqual(fd_nvi.attrib.get("name"), "FrankenDriverCert")
        self.assertEqual({el.attrib.get("name") for el in fd_nvi.findall("./manifest/file")}, {"FrankenDriver.nvi", "FrankenDriver.cer"})

    def test_apply_slim_trim_and_setup_cfg_full_mode(self):
        with tempfile.TemporaryDirectory() as td:
            for d in ("ShadowPlay", "NVPCF", "PPC", "NvApp/PrivacyPolicy", "NvApp/FunctionalConsent_1", "NvApp/cef"):
                os.makedirs(os.path.join(td, d), exist_ok=True)
                with open(os.path.join(td, d, "f.txt"), "w") as f:
                    f.write("x")
            with open(os.path.join(td, "NvApp", "EULA.txt"), "w") as f:
                f.write("eula")
            b.apply_slim_trim(td)
            self.assertFalse(os.path.exists(os.path.join(td, "ShadowPlay")))
            self.assertFalse(os.path.exists(os.path.join(td, "NVPCF")))
            self.assertFalse(os.path.exists(os.path.join(td, "PPC")))
            self.assertFalse(os.path.exists(os.path.join(td, "NvApp", "cef")))
            self.assertTrue(os.path.isfile(os.path.join(td, "NvApp", "EULA.txt")))
            self.assertTrue(os.path.isdir(os.path.join(td, "NvApp", "FunctionalConsent_1")))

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

    def test_verify_nvcpl_pe_imports_rejects_uwp_and_accepts_compressed(self):
        if b.pefile is None:
            self.skipTest("pefile not installed")
        with tempfile.TemporaryDirectory() as td:
            nvcpl_dir = os.path.join(td, "Display.NVCPL")
            drv_dir = os.path.join(td, "Display.Driver")
            os.makedirs(nvcpl_dir, exist_ok=True)
            os.makedirs(os.path.join(drv_dir, "sub"), exist_ok=True)
            with open(os.path.join(nvcpl_dir, "nvcplui.exe"), "wb") as f:
                f.write(b"MZ")
            with open(os.path.join(drv_dir, "sub", "nvapi64.dl_"), "wb") as f:
                f.write(b"comp")

            def _fake_pe_with_imports(dll_names):
                pe_obj = mock.MagicMock()
                entries = []
                for dn in dll_names:
                    e = mock.MagicMock()
                    e.dll = dn.encode("ascii")
                    entries.append(e)
                pe_obj.DIRECTORY_ENTRY_IMPORT = entries
                return pe_obj

            with mock.patch.object(b.pefile, "PE", return_value=_fake_pe_with_imports(["nvapi64.dll", "KERNEL32.dll"])):
                b._verify_nvcpl_pe_imports(nvcpl_dir, drv_dir)

            with mock.patch.object(b.pefile, "PE", return_value=_fake_pe_with_imports(["vcruntime140_1_app.dll"])):
                with self.assertRaises(RuntimeError):
                    b._verify_nvcpl_pe_imports(nvcpl_dir, drv_dir)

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
            with open(os.path.join(td, "setup.cfg"), "w", encoding="utf-8") as f:
                f.write('''<setup><install>
<sub-package name="FrankenDriverCert"/>
<sub-package name="Display.NVCPL"/>
<sub-package name="Display.Driver"><dependencies><package package="FrankenDriverCert" type="after"/></dependencies></sub-package>
</install></setup>''')

            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["signtool"], 0)):
                b.run_smoke_check(td, "signtool.exe", keep_telemetry=False)

                # Break RM1457588=0
                with open(os.path.join(dd, "nv_dispi.inf"), "w", encoding="utf-8") as f:
                    f.write("[SourceDisksFiles.amd64]\nnvlddmkm.sys = 1\n[nv_miscBase_addreg__01]\nHKR,,RM1457588,%REG_DWORD%,0\n")
                with self.assertRaises(RuntimeError):
                    b.run_smoke_check(td, "signtool.exe", keep_telemetry=False)

    def test_integrate_subpackages_syncs_cert_hash_version_and_signs_helper(self):
        with tempfile.TemporaryDirectory() as td:
            unpack_dir = os.path.join(td, "unpack")
            nvcpl_src = os.path.join(unpack_dir, "Display.Driver", "NVCPL")
            os.makedirs(nvcpl_src, exist_ok=True)
            with zipfile.ZipFile(os.path.join(nvcpl_src, "NVCPL.appx"), "w") as zf:
                for fn in ("nvcplui.exe", "nvcpluir.dll", "nvImage.dll", "NvGpuUtilization.exe", "EULA.txt"):
                    zf.writestr(fn, b"ok")
                zf.writestr("AppxManifest.xml", '<Package><Identity Version="8.1.970.0"/></Package>')

            cer_path = os.path.join(td, "test.cer")
            cer_bytes = b"CERT-BYTES-XYZ"
            with open(cer_path, "wb") as f:
                f.write(cer_bytes)
            digest = hashlib.sha256(cer_bytes).digest()
            expected_ver = f"2026.{struct.unpack_from('>HHH', digest, 0)[0]}.{struct.unpack_from('>HHH', digest, 0)[1]}.{struct.unpack_from('>HHH', digest, 0)[2]}"

            signed_targets = []

            def fake_run(cmd, **kwargs):
                if cmd and cmd[0] == "signtool.exe" and "sign" in cmd:
                    signed_targets.append(cmd[-1])
                return subprocess.CompletedProcess(cmd, 0)

            helper_path = os.path.join(unpack_dir, "Display.NVCPL", "install_helper.exe")
            with mock.patch.object(b, "compile_install_helper", return_value=helper_path), \
                 mock.patch.object(b, "_verify_nvcpl_pe_imports"), \
                 mock.patch("subprocess.run", side_effect=fake_run):
                b.integrate_custom_subpackages(unpack_dir, REPO_DIR, cer_path, signtool="signtool.exe", pfx_path="c.pfx", pfx_pass="1234")

            fd_out = b._read_xml(os.path.join(unpack_dir, "FrankenDriver", "FrankenDriver.nvi"))
            ver_el = next(el for el in fd_out.findall("./strings/string") if el.attrib.get("name") == "version")
            self.assertEqual(ver_el.attrib["value"], expected_ver)
            self.assertEqual(signed_targets, [helper_path])

            # Empty <if> removal inside patch_display_driver_nvi
            with open(os.path.join(unpack_dir, "Display.Driver", "DisplayDriver.nvi"), "w", encoding="utf-8") as f:
                f.write('<nvi><phases><if filter="minRS1"><exe phase="cplAppxPackageInstall"/></if></phases></nvi>')
            b.patch_display_driver_nvi(unpack_dir, keep_telemetry=False)
            dd_out = b._read_xml(os.path.join(unpack_dir, "Display.Driver", "DisplayDriver.nvi"))
            self.assertFalse(dd_out.findall("./phases/if"))


if __name__ == "__main__":
    unittest.main()
