<div align="center">

[![Русский](https://img.shields.io/badge/Язык-Русский-1f883d?style=for-the-badge)](README.md)
[![English](https://img.shields.io/badge/Language-English-0969da?style=for-the-badge)](#)

<br>

<a href="https://github.com/lnp/openfrankendriver_v1"><img src="assets/header.svg" alt="OpenFrankenDriver v1" width="100%"></a>
<br>

**Open-source native NVIDIA driver (NVI2 Edition) for mobile-on-desktop mutant GPUs**  
*(RTX 50x0m / 40x0m / 30x0m / 20x0m / GTX 1660m and mobile Quadro/RTX Ada/Blackwell models in [`data/devices.json`](data/devices.json))*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![NVIDIA Driver](https://img.shields.io/badge/NVIDIA-DCH%20WHQL-76B900?logo=nvidia)](https://www.nvidia.com)
[![Anti-Cheat Ready](https://img.shields.io/badge/Anti--Cheat-EAC%20%7C%20BattlEye%20%7C%20Vanguard%20%7C%20VAC-success)](docs/ARCHITECTURE.md)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011%20(64--bit)-0078D6?logo=windows)](docs/SUPPORTED_DEVICES.md)

<br>

<a href="https://disk.yandex.ru/d/Tr1OtMxW69En1Q"><img src="assets/btn_download_621_47_en.svg" alt="Download OpenFrankenDriver 621.47 WHQL (v1.1.1) — Yandex Disk" height="48"></a>&nbsp;&nbsp;&nbsp;<a href="https://boosty.to/defrag"><img src="assets/btn_boosty.svg" alt="Support on Boosty" height="48"></a>

<br><br>

[**Key Differences**](#openfrankendriver-v1--vs-official-nvidia-driver) • [**Quick Install**](#quick-install) • [**Build From Source**](#how-to-build-from-official-nvidia-drivers) • [**Supported GPUs**](docs/SUPPORTED_DEVICES.md) • [**Architecture**](docs/ARCHITECTURE.md) • [**NVI2 Reversing**](docs/NVI2_ROADMAP.md) • [**Troubleshooting**](docs/TROUBLESHOOTING.md)

</div>

---

## OpenFrankenDriver v1 — vs. Official NVIDIA Driver

<table>
  <tbody>
    <tr>
      <td width="224" align="center" valign="middle">
        <img src="assets/kpi_v1_install_en.svg" width="212" alt="~1.5–2 min, slim NVI2, nv_dispi.inf only">
      </td>
      <td valign="middle">
        <img src="assets/tag_g1.svg" height="16" align="absmiddle" alt="01 /">&nbsp; Mutant GPU database in <code>data/devices.json</code> (<code>RM1457588=1</code>, Win 10/11)<br>
        <img src="assets/tag_g2.svg" height="16" align="absmiddle" alt="02 /">&nbsp; Strips all OEM INFs (except <code>nv_dispi.inf</code>) &amp; WSL2 — fast NVI2 start<br>
        <img src="assets/tag_g3.svg" height="16" align="absmiddle" alt="03 /">&nbsp; Zero NvApp, CEF, NvTelemetry, _nvtopps (<code>DisableLoad=1</code>), or web iframes<br>
        <img src="assets/tag_g4.svg" height="16" align="absmiddle" alt="04 /">&nbsp; Offline Win32 <code>nvcplui.exe</code> via native C helper (no MS Store needed)<br>
        <img src="assets/tag_g5.svg" height="16" align="absmiddle" alt="05 /">&nbsp; Untouched <code>nvlddmkm.sys</code> (EAC/BattlEye/Vanguard/VAC), unit tests + <code>--audit</code>
      </td>
    </tr>
    <tr>
      <td width="224" align="center" valign="middle">
        <img src="assets/kpi_stock_time_en.svg" width="212" alt="~5 min, OEM INFs, WSL2 & CEF bloat">
      </td>
      <td valign="middle">
        <img src="assets/tag_r1.svg" height="16" align="absmiddle" alt="01 /">&nbsp; Stops mobile-on-desktop mutant GPUs with Error 43 (missing HWID/RM flag)<br>
        <img src="assets/tag_r2.svg" height="16" align="absmiddle" alt="02 /">&nbsp; Single-threaded scan of dozens of OEM INFs (&gt;50 MB) + ~600 MB WSL2 payload<br>
        <img src="assets/tag_r3.svg" height="16" align="absmiddle" alt="03 /">&nbsp; Bundles NVIDIA App (<code>libcef.dll</code>), <code>NvTelemetry</code>, <code>_nvtopps</code>, &amp; <code>NGXUpdater</code><br>
        <img src="assets/tag_r4.svg" height="16" align="absmiddle" alt="04 /">&nbsp; Locks Control Panel behind Microsoft Store AppX (<code>Dism.exe</code> breaks on LTSC)
      </td>
    </tr>
  </tbody>
</table>

### Key Differences From the Official NVIDIA Driver (DCH WHQL)

**OpenFrankenDriver v1** keeps NVIDIA's official installer engine (`setup.exe` + `NVI2.DLL` + `PackageLauncher.exe`) for full compatibility with stock uninstall/upgrade flows and dependency handling (PhysX, HDAudio, VC++ Runtime), while fixing the stock package's bottlenecks and restrictions:

- **Enables Mutant GPUs Without Patching Kernel Binaries:** [`scripts/inject.py`](scripts/inject.py) injects mutant GPU entries from [`data/devices.json`](data/devices.json) into `Display.Driver\nv_dispi.inf` with dynamic `SectionXXX` donor pools (+ fallback chains) across active `[Manufacturer]` tables and `HKR,,RM1457588,%REG_DWORD%,1` — bypassing Error 43 without modifying `nvlddmkm.sys`.
- **Strips OEM INFs & WSL2 Libraries:** Stock `NVI2.DLL` single-threadedly parses dozens of `.inf` files (>50 MB total, including the laptop `nvlti.inf`), burning 1.5–3 minutes before setup even begins. By default v1 keeps only `nv_dispi.inf` and strips Linux/WSL2 `.so`/ELF binaries (~600 MB) cleanly from INF directives for faster unpacking and smaller builds (opt back in anytime via `--keep-oem-infs` and `--keep-wsl`).
- **Debloated From `NVIDIA App`, Telemetry & Web Stalls:** The default slim profile uses an explicit core allowlist (`Display.Driver`, `Display.NVCPL`, `FrankenDriverCert`, `PhysX`, `HDAudio`, `NVWMI`, `MSVCRT`), automatically cutting `NvApp` (`libcef.dll`), `ShadowPlay`, `FrameViewSdk`, `NvContainer`, `NvTelemetry`, `PPC`/`NVPCF`, and any unknown future bloat while keeping only legal/consent files referenced by `setup.cfg` `<manifest>`; it also removes `presentations.cfg` (`gfwsl.geforce.com` `iframe`) and `NGXUpdater`, and sets `DisableLoad=1` for `_nvtopps`/`NvTopps` in `DisplayDriver.nvi`.
- **Standalone Classic Win32 Control Panel:** Stock installers hide the Control Panel behind Microsoft Store AppX (`Dism.exe` / PowerShell), which fails on Windows LTSC and compact builds. v1 removes Store NVCPL installation (`removeCPLInstallData`, `cplAppxPackageInstall`, `removeUserInstalledNVCPLAppx`), forces cleanup of conflicting Store NVCPL / `InstalledPfns` leftovers, enforces `Parameters\Global\Startup\*` protection in `nv_dispi.inf` (`Display.Driver`), manages `NVTweak` (`EnableNvcplUIOnDCH`) declaratively in [`src/NVCPL.nvi`](src/NVCPL.nvi) (`RegisterNvTweak`), and deploys `nvcplui.exe` + shortcuts via a signed native C helper ([`src/install_helper.c`](src/install_helper.c)) without breaking driver keys on standalone panel uninstall.
- **Zero-Touch Trust, Diagnostics & Strict Verification:** [`src/FrankenDriver.nvi`](src/FrankenDriver.nvi) silently registers the local code-signing cert in `Root` and `TrustedPublisher` (zero Windows Security popups, `testsigning` stays off), `NVI2` writes verbose setup logs to `C:\OpenFrankenDriver_Log\LOG.setup.exe.log` by default (disable at build time with `--no-install-log`), and [`scripts/build.py`](scripts/build.py) rebuilds and signs the security catalog from INF `CatalogFile=` (`nv_disp.cat`, SHA256 + RFC3161 DigiCert/Sectigo), validates `nvcplui.exe` PE imports, verifies `[SourceDisksFiles*]` / `.nvi` contracts via Smoke Checks (`25` offline tests in [`tests/test_pipeline.py`](tests/test_pipeline.py)), and ships [`scripts/verify_installed.ps1`](scripts/verify_installed.ps1) for live post-install checks.

---

## Quick Install

1. **Download the latest installer** (`OpenFrankenDriver_621.47_WHQL.exe`, `858,749,104` bytes, `SHA256: 4C46A294B7CC45B125832B8D39B5F26A6190070174BC4295BE6B10DF30CD299E`):
   - directly from **[Yandex Disk](https://disk.yandex.ru/d/Tr1OtMxW69En1Q)**;
   - or via **[GitHub Releases](https://github.com/lnp/openfrankendriver_v1/releases)** (full changelog included).
2. *(Recommended if switching from broken drivers or persistent Error 43)* Run **DDU (Display Driver Uninstaller)** in Windows Safe Mode first.
3. Launch `OpenFrankenDriver_621.47_WHQL.exe` *(if Windows SmartScreen prompts, click More info → Run anyway — the installer is signed with the project's local code-signing certificate; Windows `testsigning` mode is never required)*.
4. Follow the NVIDIA setup wizard (certificate trust, Display Driver, and standalone Win32 Control Panel are deployed automatically; setup logs are written to `C:\OpenFrankenDriver_Log\LOG.setup.exe.log`).
5. Once complete, your mutant GPU initializes without Error 43, with **NVIDIA Control Panel** available on the desktop context menu, Desktop, and Start Menu (you can verify everything with [`scripts/verify_installed.ps1`](scripts/verify_installed.ps1)). Standard uninstall works via **Windows Settings → Installed apps**.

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
   - Extracts the official installer and patches `Display.Driver\nv_dispi.inf` via [`scripts/inject.py`](scripts/inject.py) (mutant GPU database from [`data/devices.json`](data/devices.json) with profile fallbacks, `RM1457588=1` with automatic `[OpenFrankenDriver_RM_AddReg]` fallback, stripping `nvpcf.inf`/`nvppc.inf` and WSL2 directives);
   - Strips OEM INFs (keeping `nv_dispi.inf`) and Linux/WSL2 binaries by default (opt back in via `--keep-oem-infs` / `--keep-wsl`);
   - Uses an allowlist-driven default slim profile (`--full` restores NVIDIA App / Overlay / ShadowPlay / FrameViewSDK while `_nvtopps` / `NGXUpdater` telemetry stays disabled unless `--keep-telemetry` is passed) while preserving legal/consent files referenced by `setup.cfg`;
   - Patches `DisplayDriver.nvi` (strips `removeCPLInstallData`, `cplAppxPackageInstall` / `Dism.exe`, unwraps `!is*` guards while keeping `minRS1` for unconditional Store NVCPL cleanup, disables `NGXUpdater`, adds `_nvtopps` + `NvTopps` `DisableLoad=1`);
   - Extracts Win32 `nvcplui.exe` into `Display.NVCPL` (or uses `--nvcpl-source` fallback), adds signed `install_helper.exe`, verifies PE imports, builds and signs the `CatalogFile=` security catalog (`makecat` + RFC3161 DigiCert/Sectigo);
   - Runs **Smoke Checks** across INF, `[SourceDisksFiles*]`, `NV_DISP.CAT`, `setup.cfg`, `bare!="true"` and `.nvi` manifest contracts, attaches the dynamically extracted `PackageLauncher.exe` SFX stub (with `-log:C:\OpenFrankenDriver_Log -loglevel:6` enabled by default unless `--no-install-log` is passed) to a solid `payload.7z` (`-mx=4 -ms=on`, or `-mx=1 -ms=on` with `--fast`), and verifies the final `.exe` via `signtool verify /pa` + `7z t`.

   See [HOW_TO_BUILD.md](docs/HOW_TO_BUILD.md) *(documentation in `docs/` is currently in Russian)* for all CLI flags (`--full`, `--keep-oem-infs`, `--keep-wsl`, `--keep-telemetry`, `--nvcpl-source`, `--pfx`, `--cer`, `--audit`, `--fast`, `--install-log`, `--no-install-log`, `--rebuild-helper`) and the manual step-by-step build reference.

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
