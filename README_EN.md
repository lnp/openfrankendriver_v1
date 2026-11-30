<div align="center">

[![Русский](https://img.shields.io/badge/Язык-Русский-1f883d?style=for-the-badge)](README.md)
[![English](https://img.shields.io/badge/Language-English-0969da?style=for-the-badge)](#)

<br>

<a href="https://github.com/lnp/openfrankendriver_v1"><img src="assets/header.svg" alt="OpenFrankenDriver v1" width="100%"></a>
<br>

**Open-source native NVIDIA driver (NVI2 Edition) for mobile-on-desktop mutant GPUs**  
*(RTX 4070m, RTX 4060m, RTX 3070m, RTX 3060m, RTX 2060m, GTX 1660m and 64 other AD106/GA104/GA106/TU106 configurations)*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![NVIDIA Driver Version](https://img.shields.io/badge/NVIDIA-621.40%20WHQL-76B900?logo=nvidia)](https://www.nvidia.com)
[![Anti-Cheat Ready](https://img.shields.io/badge/Anti--Cheat-EAC%20%7C%20BattlEye%20%7C%20Vanguard%20%7C%20VAC-success)](docs/ARCHITECTURE.md)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011%20(64--bit)-0078D6?logo=windows)](docs/SUPPORTED_DEVICES.md)

<br>

<a href="https://github.com/lnp/openfrankendriver_v1/releases"><img src="assets/btn_download_en.svg" alt="Download OpenFrankenDriver 621.40 v1 (GitHub Releases, ~818 MiB)" height="48"></a>&nbsp;&nbsp;&nbsp;<a href="https://boosty.to/defrag"><img src="assets/btn_boosty.svg" alt="Support on Boosty" height="48"></a>

<br><br>

[**Key Differences**](#openfrankendriver-v1--vs-official-nvidia-driver) • [**Quick Install**](#quick-install) • [**Build From Source**](#how-to-build-from-official-nvidia-drivers) • [**Supported GPUs**](docs/SUPPORTED_DEVICES.md) • [**Architecture**](docs/ARCHITECTURE.md) • [**NVI2 Reversing**](docs/NVI2_ROADMAP.md) • [**Troubleshooting**](docs/TROUBLESHOOTING.md)

</div>

---

## OpenFrankenDriver v1 — vs. Official NVIDIA Driver

<table>
  <tbody>
    <tr>
      <td width="224" align="center" valign="middle">
        <img src="assets/kpi_v1_install_en.svg" width="212" alt="~1.5–2 min, ~818 MiB, 70 GPU">
      </td>
      <td valign="middle">
        <img src="assets/tag_g1.svg" height="16" align="absmiddle" alt="01 /">&nbsp; 70 mutant GPU configs (<code>RM1457588=1</code>, Win 10/11) — zero kernel patches<br>
        <img src="assets/tag_g2.svg" height="16" align="absmiddle" alt="02 /">&nbsp; Strips 42 OEM INFs (&gt;50 MB) &amp; ~610 MB WSL2 — removes NVI2 startup stall<br>
        <img src="assets/tag_g3.svg" height="16" align="absmiddle" alt="03 /">&nbsp; Zero NvApp, CEF, NvTelemetry, _nvtopps (<code>DisableLoad=1</code>), or web iframes<br>
        <img src="assets/tag_g4.svg" height="16" align="absmiddle" alt="04 /">&nbsp; Offline Win32 <code>nvcplui.exe</code> via native C helper (no MS Store needed)<br>
        <img src="assets/tag_g5.svg" height="16" align="absmiddle" alt="05 /">&nbsp; Untouched <code>nvlddmkm.sys</code> (EAC/BattlEye/Vanguard/VAC), 15 tests + <code>--audit</code>
      </td>
    </tr>
    <tr>
      <td width="224" align="center" valign="middle">
        <img src="assets/kpi_stock_info_en.svg" width="212" alt="~988 MiB, 43 .inf, ~4–5 min">
      </td>
      <td valign="middle">
        <img src="assets/tag_r1.svg" height="16" align="absmiddle" alt="01 /">&nbsp; Stops mobile-on-desktop mutant GPUs with Error 43 (missing HWID/RM flag)<br>
        <img src="assets/tag_r2.svg" height="16" align="absmiddle" alt="02 /">&nbsp; Single-threaded scan of 43 INFs (&gt;50 MB) + ~610 MB WSL2 <code>.so</code>/ELF payload<br>
        <img src="assets/tag_r3.svg" height="16" align="absmiddle" alt="03 /">&nbsp; Bundles NVIDIA App (<code>libcef.dll</code>), <code>NvTelemetry</code>, <code>_nvtopps</code>, &amp; <code>NGXUpdater</code><br>
        <img src="assets/tag_r4.svg" height="16" align="absmiddle" alt="04 /">&nbsp; Locks Control Panel behind Microsoft Store AppX (<code>Dism.exe</code> breaks on LTSC)
      </td>
    </tr>
  </tbody>
</table>

### Key Differences From the Official NVIDIA Driver (`621.40 WHQL DCH`)

**OpenFrankenDriver v1** keeps NVIDIA's official installer engine (`setup.exe` + `NVI2.DLL` + `PackageLauncher.exe`) for full compatibility with stock uninstall/upgrade flows and dependency handling (PhysX, HDAudio, VC++ Runtime), while fixing the stock package's bottlenecks and restrictions:

- **Enables Mutant GPUs Without Patching Kernel Binaries:** [`scripts/inject.py`](scripts/inject.py) injects **70 mutant GPU entries** from [`data/devices.json`](data/devices.json) into `Display.Driver\nv_dispi.inf` with dynamic `SectionXXX` donor pools (`17134` & `26200`) and `HKR,,RM1457588,%REG_DWORD%,1` — bypassing Error 43 without modifying `nvlddmkm.sys`.
- **Strips 42 OEM INFs & ~610 MB WSL2 Libraries:** Stock `NVI2.DLL` single-threadedly parses all **43 `.inf` files** (>50 MB total, including the 14.8 MB laptop `nvlti.inf`), burning 1.5–3 minutes before setup even begins. By default v1 keeps only `nv_dispi.inf` and strips 22 Linux/WSL2 `.so`/ELF binaries (609.6 MB) cleanly from INF directives, shrinking the installer from `~988 MiB` down to `~818 MiB` (opt back in anytime via `--keep-oem-infs` and `--keep-wsl`).
- **Debloated From `NVIDIA App`, Telemetry & Web Stalls:** The default slim profile removes `NvApp` (`libcef.dll`), `Overlay`, `ShadowPlay`, `FrameViewSdk`, `NvContainer`, `NvTelemetry`, and `PPC`/`NVPCF`, strips `presentations.cfg` (`gfwsl.geforce.com` `iframe`) and `NGXUpdater`, and writes `DisableLoad=1` for `_nvtopps`/`NvTopps` in `DisplayDriver.nvi` to prevent background SSD wear.
- **Standalone Classic Win32 Control Panel:** Stock installers hide the Control Panel behind Microsoft Store AppX (`Dism.exe` / PowerShell), which fails on Windows LTSC and compact builds. v1 removes those Store phases (`removeCPLInstallData`, `cplAppxPackageInstall`, `removeUserInstalledNVCPLAppx`) and installs `nvcplui.exe` directly via a signed native C helper ([`src/install_helper.c`](src/install_helper.c)).
- **Zero-Touch Trust & Strict Build Verification:** [`src/FrankenDriver.nvi`](src/FrankenDriver.nvi) silently registers the local code-signing cert in `Root` / `CA` / `TrustedPublisher` (zero Windows Security popups, `testsigning` stays off), while [`scripts/build.py`](scripts/build.py) rebuilds and signs `nv_disp.cat` (`CatalogVersion=2`, SHA256 + RFC3161 DigiCert), validates `nvcplui.exe` PE imports, verifies `[SourceDisksFiles*]` / `.nvi` manifests via Smoke Checks, and signs the final `.exe`.

---

## Quick Install

1. **Download the installer** from [GitHub Releases](https://github.com/lnp/openfrankendriver_v1/releases) (`OpenFrankenDriver_621.40_WHQL.exe`, `~818 MiB`).
2. *(Recommended if switching from broken drivers or persistent Error 43)* Run **DDU (Display Driver Uninstaller)** in Windows Safe Mode first.
3. Launch `OpenFrankenDriver_621.40_WHQL.exe` *(if Windows SmartScreen prompts, click More info → Run anyway — the installer is signed with the project's local code-signing certificate; Windows `testsigning` mode is never required)*.
4. Follow the NVIDIA setup wizard (certificate trust, Display Driver, and standalone Win32 Control Panel are deployed automatically).
5. Once complete, your mutant GPU initializes without Error 43, with **NVIDIA Control Panel** available on the desktop context menu, Desktop, and Start Menu. Standard uninstall works via **Windows Settings → Installed apps**.

---

## How to Build From Official NVIDIA Drivers

You can build OpenFrankenDriver v1 cleanly from any official NVIDIA DCH WHQL installer downloaded from [nvidia.com](https://www.nvidia.com/drivers).

### Method 1: Automated Build Script (Recommended)

1. Prerequisites: **Python 3.10+** and **`pefile`** (`pip install pefile`), **7-Zip**, **Windows 10/11 SDK** (`makecat.exe`, `signtool.exe`), and optionally **Visual Studio Build Tools / MSVC** (to recompile [`src/install_helper.c`](src/install_helper.c)).
2. Download an official clean NVIDIA WHQL installer from nvidia.com.
3. *(Optional)* Run offline unit tests and a fast pre-flight `--audit` on a new NVIDIA package without repacking:
   ```cmd
   python -m unittest discover -s tests -v
   python scripts/build.py --nvidia-exe "path\to\official_driver.exe" --audit
   ```
4. Run the automated builder *(on first run without an existing `.pfx`, open an elevated Administrator prompt so `scripts/create_cert.ps1` can generate and trust a local certificate)*:
   ```cmd
   python scripts/build.py --nvidia-exe "path\to\official_driver.exe"
   ```

   The builder automatically:
   - Extracts the official installer and patches `Display.Driver\nv_dispi.inf` via [`scripts/inject.py`](scripts/inject.py) (**70 mutant GPUs** from [`data/devices.json`](data/devices.json), `RM1457588=1`, stripping `nvpcf.inf`/`nvppc.inf` and WSL2 directives);
   - Strips 42 laptop/OEM INFs (keeping `nv_dispi.inf`) and ~610 MB of WSL2 binaries by default (opt back in via `--keep-oem-infs` / `--keep-wsl`);
   - Uses the default slim profile (`--full` keeps NVIDIA App / Overlay / ShadowPlay / FrameViewSDK / telemetry) while preserving EULA/consent files;
   - Patches `DisplayDriver.nvi` (strips `removeCPLInstallData`, Store AppX/`Dism.exe`/PowerShell, and `NGXUpdater`; adds `_nvtopps` `DisableLoad=1`);
   - Extracts Win32 `nvcplui.exe` into `Display.NVCPL`, compiles and signs `install_helper.exe`, verifies PE imports, builds and signs `nv_disp.cat` (`makecat` + RFC3161 DigiCert);
   - Runs **Smoke Checks** across INF, `[SourceDisksFiles*]`, `NV_DISP.CAT`, `setup.cfg`, and `.nvi` manifests, attaches the dynamically extracted `PackageLauncher.exe` SFX stub, and verifies the final `.exe` via `signtool verify /pa`.

   See [HOW_TO_BUILD.md](docs/HOW_TO_BUILD.md) *(documentation in `docs/` is currently in Russian)* for all CLI flags (`--full`, `--keep-oem-infs`, `--keep-wsl`, `--keep-telemetry`, `--pfx`, `--audit`).

### Method 2: Manual Step-by-Step Modification

> For complete, reproducible builds [`scripts/build.py`](scripts/build.py) is recommended. Key manual steps (see [HOW_TO_BUILD.md](docs/HOW_TO_BUILD.md) for details):

1. Extract the official `.exe` with `7z x "driver.exe" -obuild_temp\driver_unpacked -y`.
2. Patch `nv_dispi.inf`: `python scripts/inject.py build_temp/driver_unpacked/Display.Driver/nv_dispi.inf --strip-ppc --strip-wsl`.
3. Stage `FrankenDriver\` (`src/FrankenDriver.nvi` + `.cer`) and `Display.NVCPL\` (`src/NVCPL.nvi` + `install_helper.exe` + the 5 files from `Display.Driver\NVCPL\*.appx`).
4. Temporarily expand `.dl_` / `.ex_` / `.sy_` via `expand`, generate `nv_disp.cat` (`makecat -v nv_disp.cdf`), and sign it (`signtool sign ... /tr http://timestamp.digicert.com /td SHA256 nv_disp.cat`).
5. Patch `DisplayDriver.nvi` and `setup.cfg`, pack `payload.7z` (`-m0=LZMA2:d24 -mf=off -mx=4 -ms=on -mmt=16`), prepend the `PackageLauncher.exe` SFX stub, and sign the final `.exe`.

---

## Security & WHQL Integrity

- **No patched kernel drivers:** `nvlddmkm.sys` and NVIDIA user-mode/kernel graphics libraries (DirectX, Vulkan, CUDA, OpenCL) remain byte-for-byte identical to NVIDIA's WHQL release. Only the rebuilt `nv_disp.cat` catalog (required after adding HWIDs to `nv_dispi.inf`), `install_helper.exe`, and the final installer `.exe` carry the project's signature.
- **No test-signing mode:** `bcdedit /set testsigning on` is never used.
- **Anti-Cheat compatibility:** **Easy Anti-Cheat**, **BattlEye**, **Riot Vanguard**, **Valve Anti-Cheat (CS2)**, and **FaceIT** work normally because kernel binaries stay genuine and untouched.

---

## Contributing & Hardware Submissions

If your mutant GPU is not yet listed in [Supported Devices](docs/SUPPORTED_DEVICES.md), please open an [Issue](https://github.com/lnp/openfrankendriver_v1/issues) with its Hardware ID from Device Manager and a GPU-Z screenshot.

---

## License

Build scripts, `install_helper.c`, `.nvi` manifests, and device database are licensed under the **MIT License** ([LICENSE](LICENSE)). NVIDIA drivers and binaries remain proprietary property of NVIDIA Corporation.
