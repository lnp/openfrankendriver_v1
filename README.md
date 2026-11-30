<div align="center">

[![Русский](https://img.shields.io/badge/Язык-Русский-1f883d?style=for-the-badge)](#)
[![English](https://img.shields.io/badge/Language-English-0969da?style=for-the-badge)](README_EN.md)

<br>

<a href="https://github.com/lnp/openfrankendriver_v1"><img src="assets/header.svg" alt="OpenFrankenDriver v1" width="100%"></a>
<br>

**Открытый нативный драйвер NVIDIA (NVI2 Edition) для мобильно-десктопных видеокарт-мутантов**  
*(RTX 4070m, RTX 4060m, RTX 3070m, RTX 3060m, RTX 2060m, GTX 1660m и ещё 64 конфигурации на чипах AD106/GA104/GA106/TU106)*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![NVIDIA Driver Version](https://img.shields.io/badge/NVIDIA-621.40%20WHQL-76B900?logo=nvidia)](https://www.nvidia.com)
[![Anti-Cheat Ready](https://img.shields.io/badge/Anti--Cheat-EAC%20%7C%20BattlEye%20%7C%20Vanguard%20%7C%20VAC-success)](docs/ARCHITECTURE.md)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011%20(64--bit)-0078D6?logo=windows)](docs/SUPPORTED_DEVICES.md)

<br>

<a href="https://github.com/lnp/openfrankendriver_v1/releases"><img src="assets/btn_download_ru.svg" alt="Скачать OpenFrankenDriver 621.40 v1 (GitHub Releases, ~818 МиБ)" height="48"></a>&nbsp;&nbsp;&nbsp;<a href="https://boosty.to/defrag"><img src="assets/btn_boosty.svg" alt="Поддержать проект на Boosty" height="48"></a>

<br><br>

[**Ключевые отличия**](#openfrankendriver-v1--отличия-от-официального-драйвера) • [**Быстрая установка**](#быстрая-установка) • [**Сборка с нуля**](#как-собрать-драйвер-самостоятельно) • [**Видеокарты**](docs/SUPPORTED_DEVICES.md) • [**Архитектура**](docs/ARCHITECTURE.md) • [**Разбор NVI2**](docs/NVI2_ROADMAP.md) • [**Проблемы**](docs/TROUBLESHOOTING.md)

</div>

---

## OpenFrankenDriver v1 — отличия от официального драйвера

<table>
  <tbody>
    <tr>
      <td width="224" align="center" valign="middle">
        <img src="assets/kpi_v1_install_ru.svg" width="212" alt="~1.5–2 мин, ~818 МиБ, 70 GPU">
      </td>
      <td valign="middle">
        <img src="assets/tag_g1.svg" height="16" align="absmiddle" alt="01 /">&nbsp; 70 конфигураций карт-мутантов (<code>RM1457588=1</code>, Win 10/11)<br>
        <img src="assets/tag_g2.svg" height="16" align="absmiddle" alt="02 /">&nbsp; Вырезано 42 OEM INF (&gt;50 МБ) и ~610 МБ WSL2 — быстрый старт NVI2<br>
        <img src="assets/tag_g3.svg" height="16" align="absmiddle" alt="03 /">&nbsp; Без NvApp, CEF, NvTelemetry, _nvtopps (<code>DisableLoad=1</code>) и iframe<br>
        <img src="assets/tag_g4.svg" height="16" align="absmiddle" alt="04 /">&nbsp; Автономная Win32-панель <code>nvcplui.exe</code> без Store и интернета<br>
        <img src="assets/tag_g5.svg" height="16" align="absmiddle" alt="05 /">&nbsp; Нетронутый <code>nvlddmkm.sys</code> (EAC/BattlEye/Vanguard/VAC), 15 тестов + <code>--audit</code>
      </td>
    </tr>
    <tr>
      <td width="224" align="center" valign="middle">
        <img src="assets/kpi_stock_info_ru.svg" width="212" alt="~988 МиБ, 43 .inf, ~4–5 мин">
      </td>
      <td valign="middle">
        <img src="assets/tag_r1.svg" height="16" align="absmiddle" alt="01 /">&nbsp; Ошибка 43 на мобильно-десктопных картах (нет HWID и флага RM)<br>
        <img src="assets/tag_r2.svg" height="16" align="absmiddle" alt="02 /">&nbsp; 1-поточный перебор 43 INF (&gt;50 МБ) + ~610 МБ лишних WSL2 <code>.so</code>/ELF<br>
        <img src="assets/tag_r3.svg" height="16" align="absmiddle" alt="03 /">&nbsp; Тянет NVIDIA App (<code>libcef.dll</code>), <code>NvTelemetry</code>, <code>_nvtopps</code> и <code>NGXUpdater</code><br>
        <img src="assets/tag_r4.svg" height="16" align="absmiddle" alt="04 /">&nbsp; Прячет Панель управления за Microsoft Store AppX (<code>Dism.exe</code> — ломается на LTSC)
      </td>
    </tr>
  </tbody>
</table>

### Ключевые отличия от официального драйвера NVIDIA (`621.40 WHQL DCH`)

Ветка **OpenFrankenDriver v1** сохраняет штатный установщик NVIDIA (`setup.exe` + `NVI2.DLL` + `PackageLauncher.exe`) ради максимальной совместимости со штатным удалением и графом зависимостей (PhysX, HDAudio, VC++ Runtime), но точечно устраняет ключевые проблемы стокового пакета:

- **Запуск видеокарт-мутантов без патча ядра:** в `Display.Driver\nv_dispi.inf` автоматически внедряются **70 конфигураций** из [`data/devices.json`](data/devices.json) с динамическим подбором донорских `SectionXXX` под Windows 10/11 (`17134` и `26200`) и аппаратным флагом `HKR,,RM1457588,%REG_DWORD%,1` — Error 43 снимается без изменения `nvlddmkm.sys`.
- **Удаление 42 OEM INF и ~610 МБ WSL2-библиотек:** штатный `NVI2.DLL` до старта установки в один поток разбирает все **43 `.inf`-файла** (> 50 МБ, включая 14.8 МБ ноутбучный `nvlti.inf`), теряя 1.5–3 минуты ещё до прогресс-бара. По умолчанию v1 оставляет только `nv_dispi.inf` и вырезает 22 Linux/WSL2 `.so`/ELF-файла (609.6 МБ) с чисткой INF-секций и перепаковкой в `~818 МиБ` против `~988 МиБ` у стока (при необходимости возвращается флагами `--keep-oem-infs` и `--keep-wsl`).
- **Очистка от `NVIDIA App`, телеметрии и сетевых задержек:** профиль по умолчанию (`slim`) вырезает `NvApp` (`libcef.dll`), `Overlay`, `ShadowPlay`, `FrameViewSdk`, `NvContainer`, `NvTelemetry`, `PPC`/`NVPCF`, отключает онлайн-опрос `presentations.cfg` (`gfwsl.geforce.com` `iframe`) и `NGXUpdater`, а также инъектирует `DisableLoad=1` для `_nvtopps`/`NvTopps` в `DisplayDriver.nvi` (защита SSD от фоновых записей).
- **Автономная классическая Win32 Панель управления NVIDIA:** в стоковом пакете панель спрятана за Microsoft Store AppX (`Dism.exe` / PowerShell) и часто отсутствует на LTSC и облегчённых сборках Windows. В v1 Store-фазы (`removeCPLInstallData`, `cplAppxPackageInstall`, `removeUserInstalledNVCPLAppx`) вырезаны, а классическая панель (`nvcplui.exe`) извлекается напрямую в субпакет `Display.NVCPL` и разворачивается подписанным нативным C-помощником [`src/install_helper.c`](src/install_helper.c).
- **Zero-Touch доверие сертификата и строгая проверка сборки:** субпакет [`src/FrankenDriver.nvi`](src/FrankenDriver.nvi) тихо регистрирует локальный сертификат в `Root` / `CA` / `TrustedPublisher` (без красных окон Windows Security и `testsigning`), а [`scripts/build.py`](scripts/build.py) перед упаковкой пересобирает и подписывает `nv_disp.cat` (`CatalogVersion=2`, SHA256 + RFC3161 DigiCert), проверяет PE-импорты `nvcplui.exe`, целостность `[SourceDisksFiles*]` и зависимости `.nvi` в `Smoke Check`.

---

## Быстрая установка

1. **Скачайте установщик** со страницы [GitHub Releases](https://github.com/lnp/openfrankendriver_v1/releases) (`OpenFrankenDriver_621.40_WHQL.exe`, `~818 МиБ`).
2. *(При упорной Ошибке 43 или переходе со старых/битых сборок)* Удалите предыдущий драйвер через **DDU (Display Driver Uninstaller)** в безопасном режиме Windows.
3. Запустите `OpenFrankenDriver_621.40_WHQL.exe` *(при срабатывании Windows SmartScreen нажмите «Подробнее» → «Выполнить в любом случае» — пакет подписан локальным сертификатом проекта; отключать проверку подписи драйверов и включать `testsigning` не нужно)*.
4. Пройдите мастер установки NVIDIA (сертификат доверия, графический драйвер и Win32 Панель управления ставятся автоматически).
5. По завершении видеокарта определится без Ошибки 43, а классическая **Панель управления NVIDIA** появится в контекстном меню рабочего стола, на рабочем столе и в меню «Пуск». Удаление доступно штатно через **Параметры → Установленные приложения**.

---

## Как собрать драйвер самостоятельно

Вы можете взять любой официальный чистый установщик NVIDIA DCH WHQL с [nvidia.com](https://www.nvidia.com/drivers) и собрать собственный пакет OpenFrankenDriver v1 из открытых исходников.

### Способ 1: Автоматическая сборка скриптом (Рекомендуется)

1. Установите зависимости: **Python 3.10+** и **`pefile`** (`pip install pefile`), **7-Zip**, **Windows 10/11 SDK** (`makecat.exe`, `signtool.exe`) и опционально **Visual Studio Build Tools / MSVC** (для перекомпиляции [`src/install_helper.c`](src/install_helper.c)).
2. Скачайте чистый драйвер NVIDIA WHQL с сайта NVIDIA.
3. *(Опционально)* Сделайте быстрый pre-flight аудит нового установщика NVIDIA без перепаковки и прогоните оффлайн-тесты:
   ```cmd
   python -m unittest discover -s tests -v
   python scripts/build.py --nvidia-exe "путь\к\официальному_драйверу.exe" --audit
   ```
4. Запустите сборку одной командой *(при первом запуске без готового `.pfx` откройте консоль от имени Администратора, чтобы `scripts/create_cert.ps1` создал локальный сертификат)*:
   ```cmd
   python scripts/build.py --nvidia-exe "путь\к\официальному_драйверу.exe"
   ```

   Скрипт автоматически:
   - Распакует официальный драйвер и пропатчит `Display.Driver\nv_dispi.inf` через [`scripts/inject.py`](scripts/inject.py) (**70 конфигураций** из [`data/devices.json`](data/devices.json), `RM1457588=1`, удаление `nvpcf.inf`/`nvppc.inf` и WSL2-секций);
   - По умолчанию оставит только `nv_dispi.inf` (убрав 42 OEM INF) и удалит ~610 МБ WSL2-бинарников (для сохранения используйте `--keep-oem-infs` / `--keep-wsl`);
   - В режиме по умолчанию (`slim`, откат через `--full`) вырежет `NvApp` / `ShadowPlay` / `FrameViewSdk` / `NvTelemetry` / `NvContainer` / `PPC` / `NVPCF`, сохранив EULA и политики;
   - Пропатчит `DisplayDriver.nvi` (удаление `removeCPLInstallData`, Store AppX / `Dism.exe` / PowerShell и `NGXUpdater`, добавление `_nvtopps` `DisableLoad=1`);
   - Извлечёт Win32 `nvcplui.exe` в `Display.NVCPL`, скомпилирует и подпишет `install_helper.exe`, проверит PE-импорты, соберёт и подпишет `nv_disp.cat` (`makecat` + RFC3161 DigiCert);
   - Проведёт **Smoke Check** (INF, `SourceDisksFiles*`, `NV_DISP.CAT`, `setup.cfg`, все `.nvi`-манифесты), приклеит динамически извлечённый 7zSD SFX-стаб `PackageLauncher.exe` к `payload.7z` и проверит финальный `.exe` через `signtool verify /pa`.

   Подробнее обо всех флагах (`--full`, `--keep-oem-infs`, `--keep-wsl`, `--keep-telemetry`, `--pfx`, `--audit`) — в [HOW_TO_BUILD.md](docs/HOW_TO_BUILD.md).

### Способ 2: Ручная модификация шаг за шагом

> Для воспроизводимой сборки с валидацией рекомендуется [`scripts/build.py`](scripts/build.py). Ключевые этапы (подробности — в [HOW_TO_BUILD.md](docs/HOW_TO_BUILD.md)):

1. Распакуйте официальный `.exe` через `7z x "драйвер.exe" -obuild_temp\driver_unpacked -y`.
2. Запустите `python scripts/inject.py build_temp/driver_unpacked/Display.Driver/nv_dispi.inf --strip-ppc --strip-wsl`.
3. Подготовьте субпакеты `FrankenDriver\` (`src/FrankenDriver.nvi` + `.cer`) и `Display.NVCPL\` (`src/NVCPL.nvi` + `install_helper.exe` + 5 файлов из `Display.Driver\NVCPL\*.appx`).
4. Временно разверните `.dl_` / `.ex_` / `.sy_` через `expand`, соберите `nv_disp.cat` (`makecat -v nv_disp.cdf`) и подпишите каталог (`signtool sign ... /tr http://timestamp.digicert.com /td SHA256 nv_disp.cat`).
5. Пропатчите `DisplayDriver.nvi` и `setup.cfg`, упакуйте `payload.7z` (`-m0=LZMA2:d24 -mf=off -mx=4 -ms=on -mmt=16`), склейте со стабом `PackageLauncher.exe` и подпишите итоговый `.exe`.

---

## Целостность и безопасность

- **Нет патченных бинарников ядра:** `nvlddmkm.sys` и системные библиотеки NVIDIA (DirectX, Vulkan, CUDA, OpenCL) не изменяются и сохраняют заводскую подпись Microsoft/NVIDIA WHQL. Сертификатом проекта подписываются пересобранный каталог `nv_disp.cat` (из-за добавленных HWID в `nv_dispi.inf`), `install_helper.exe` и итоговый `.exe`.
- **Без тестового режима Windows:** `bcdedit /set testsigning on` не используется.
- **Совместимость с античитами:** **Easy Anti-Cheat**, **BattlEye**, **Riot Vanguard**, **Valve Anti-Cheat (CS2)** и **FaceIT** работают штатно, так как загружаемый модуль ядра `nvlddmkm.sys` оригинальный.

---

## Содействие проекту и обратная связь

Если вашей видеокарты ещё нет в списке [поддерживаемых устройств](docs/SUPPORTED_DEVICES.md), откройте [Issue](https://github.com/lnp/openfrankendriver_v1/issues), приложите Hardware ID из Диспетчера устройств и скриншот GPU-Z — добавим поддержку в базу.

---

## Лицензия

Исходные скрипты сборки, `install_helper.c`, `.nvi`-манифесты и база устройств распространяются под лицензией **MIT** ([LICENSE](LICENSE)). Бинарные драйверы NVIDIA являются собственностью NVIDIA Corporation.
