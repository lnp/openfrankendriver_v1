<div align="center">

[![Русский](https://img.shields.io/badge/Язык-Русский-1f883d?style=for-the-badge)](#)
[![English](https://img.shields.io/badge/Language-English-0969da?style=for-the-badge)](README_EN.md)

<br>

<a href="https://github.com/lnp/openfrankendriver_v1"><img src="assets/header.svg" alt="OpenFrankenDriver v1" width="100%"></a>
<br>

**Открытый нативный драйвер NVIDIA (NVI2 Edition) для мобильно-десктопных видеокарт-мутантов**  
*(RTX 50x0m / 40x0m / 30x0m / 20x0m / GTX 1660m и мобильные Quadro/RTX Ada/Blackwell из [`data/devices.json`](data/devices.json))*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![NVIDIA Driver](https://img.shields.io/badge/NVIDIA-DCH%20WHQL-76B900?logo=nvidia)](https://www.nvidia.com)
[![Anti-Cheat Ready](https://img.shields.io/badge/Anti--Cheat-EAC%20%7C%20BattlEye%20%7C%20Vanguard%20%7C%20VAC-success)](docs/ARCHITECTURE.md)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011%20(64--bit)-0078D6?logo=windows)](docs/SUPPORTED_DEVICES.md)

<br>

<a href="https://disk.yandex.ru/d/Tr1OtMxW69En1Q"><img src="assets/btn_download_621_47_ru.svg" alt="Скачать OpenFrankenDriver 621.47 WHQL (v1.1.1) — Яндекс.Диск" height="48"></a>&nbsp;&nbsp;&nbsp;<a href="https://boosty.to/defrag"><img src="assets/btn_boosty.svg" alt="Поддержать проект на Boosty" height="48"></a>

<br><br>

[**Ключевые отличия**](#openfrankendriver-v1--отличия-от-официального-драйвера) • [**Быстрая установка**](#быстрая-установка) • [**Сборка с нуля**](#как-собрать-драйвер-самостоятельно) • [**Видеокарты**](docs/SUPPORTED_DEVICES.md) • [**Архитектура**](docs/ARCHITECTURE.md) • [**Разбор NVI2**](docs/NVI2_ROADMAP.md) • [**Проблемы**](docs/TROUBLESHOOTING.md)

</div>

---

## OpenFrankenDriver v1 — отличия от официального драйвера

<table>
  <tbody>
    <tr>
      <td width="224" align="center" valign="middle">
        <img src="assets/kpi_v1_install_ru.svg" width="212" alt="~1.5–2 мин, slim NVI2, только nv_dispi.inf">
      </td>
      <td valign="middle">
        <img src="assets/tag_g1.svg" height="16" align="absmiddle" alt="01 /">&nbsp; База карт-мутантов <code>data/devices.json</code> (<code>RM1457588=1</code>, Win 10/11)<br>
        <img src="assets/tag_g2.svg" height="16" align="absmiddle" alt="02 /">&nbsp; Удалены все OEM INF (кроме <code>nv_dispi.inf</code>) и WSL2 — быстрый старт NVI2<br>
        <img src="assets/tag_g3.svg" height="16" align="absmiddle" alt="03 /">&nbsp; Без NvApp, CEF, NvTelemetry, _nvtopps (<code>DisableLoad=1</code>) и iframe<br>
        <img src="assets/tag_g4.svg" height="16" align="absmiddle" alt="04 /">&nbsp; Автономная Win32-панель <code>nvcplui.exe</code> без Store и интернета<br>
        <img src="assets/tag_g5.svg" height="16" align="absmiddle" alt="05 /">&nbsp; Нетронутый <code>nvlddmkm.sys</code> (EAC/BattlEye/Vanguard/VAC), тесты + <code>--audit</code>
      </td>
    </tr>
    <tr>
      <td width="224" align="center" valign="middle">
        <img src="assets/kpi_stock_time_ru.svg" width="212" alt="~5 мин, OEM INF, WSL2 и CEF">
      </td>
      <td valign="middle">
        <img src="assets/tag_r1.svg" height="16" align="absmiddle" alt="01 /">&nbsp; Ошибка 43 на мобильно-десктопных картах (нет HWID и флага RM)<br>
        <img src="assets/tag_r2.svg" height="16" align="absmiddle" alt="02 /">&nbsp; 1-поточный перебор десятков OEM INF (&gt;50 МБ) + сотни МБ WSL2 <code>.so</code>/ELF<br>
        <img src="assets/tag_r3.svg" height="16" align="absmiddle" alt="03 /">&nbsp; Тянет NVIDIA App (<code>libcef.dll</code>), <code>NvTelemetry</code>, <code>_nvtopps</code> и <code>NGXUpdater</code><br>
        <img src="assets/tag_r4.svg" height="16" align="absmiddle" alt="04 /">&nbsp; Прячет Панель управления за Microsoft Store AppX (<code>Dism.exe</code> — ломается на LTSC)
      </td>
    </tr>
  </tbody>
</table>

### Ключевые отличия от официального драйвера NVIDIA (DCH WHQL)

Ветка **OpenFrankenDriver v1** сохраняет штатный установщик NVIDIA (`setup.exe` + `NVI2.DLL` + `PackageLauncher.exe`) ради максимальной совместимости со штатным удалением и графом зависимостей (PhysX, HDAudio, VC++ Runtime), но точечно устраняет ключевые проблемы стокового пакета:

- **Запуск видеокарт-мутантов без патча ядра:** в `Display.Driver\nv_dispi.inf` автоматически внедряются конфигурации из [`data/devices.json`](data/devices.json) с динамическим подбором донорских `SectionXXX` во всех активных таблицах `[Manufacturer]` и аппаратным флагом `HKR,,RM1457588,%REG_DWORD%,1` — Error 43 снимается без изменения `nvlddmkm.sys`.
- **Удаление OEM INF и WSL2-библиотек:** штатный `NVI2.DLL` до старта установки в один поток разбирает десятки `.inf`-файлов (> 50 МБ, включая тяжёлый ноутбучный `nvlti.inf`), теряя 1.5–3 минуты ещё до прогресс-бара. По умолчанию v1 оставляет только `nv_dispi.inf` и вырезает Linux/WSL2 `.so`/ELF-файлы (около 600 МБ) с чисткой INF-секций и компактной перепаковкой (при необходимости возвращается флагами `--keep-oem-infs` и `--keep-wsl`).
- **Очистка от `NVIDIA App`, телеметрии и сетевых задержек:** профиль по умолчанию (`slim`) работает по белому списку (`Display.Driver`, `Display.NVCPL`, `FrankenDriverCert`, `PhysX`, `HDAudio`, `NVWMI`, `MSVCRT`), автоматически отрезая `NvApp` (`libcef.dll`), `ShadowPlay`, `FrameViewSdk`, `NvContainer`, `NvTelemetry`, `PPC`/`NVPCF` и любые будущие блоат-модули, при этом сохраняя файлы лицензии и согласий строго по ссылкам `<manifest>` из `setup.cfg`; также отключаются `presentations.cfg` (`gfwsl.geforce.com` `iframe`) и `NGXUpdater`, а для `_nvtopps`/`NvTopps` в `DisplayDriver.nvi` прописывается `DisableLoad=1` (защита SSD от фоновых записей).
- **Автономная классическая Win32 Панель управления NVIDIA:** в стоковом пакете панель спрятана за Microsoft Store AppX (`Dism.exe` / PowerShell) и часто отсутствует на LTSC и облегчённых сборках Windows. В v1 Store-установка панели (`removeCPLInstallData`, `cplAppxPackageInstall`, `removeUserInstalledNVCPLAppx`) вырезана, остаточная Store-панель / `InstalledPfns` принудительно очищаются, защита `Parameters\Global\Startup\*` (`nvxdapix.dll`) закреплена в `nv_dispi.inf`, ключи `NVTweak` (`EnableNvcplUIOnDCH`) управляются декларативно в [`src/NVCPL.nvi`](src/NVCPL.nvi) (`RegisterNvTweak`), а сама `nvcplui.exe` и ярлыки разворачиваются подписанным [`src/install_helper.c`](src/install_helper.c) без затирания ключей драйвера при отдельном удалении панели.
- **Zero-Touch доверие сертификата, диагностика и проверка сборки:** субпакет [`src/FrankenDriver.nvi`](src/FrankenDriver.nvi) тихо регистрирует локальный сертификат в `Root` и `TrustedPublisher` (без красных окон Windows Security и `testsigning`), `NVI2` по умолчанию пишет подробный лог установки в `C:\OpenFrankenDriver_Log\LOG.setup.exe.log` (отключается при сборке флагом `--no-install-log`), [`scripts/build.py`](scripts/build.py) собирает и подписывает каталог по `CatalogFile=` (`nv_disp.cat`, SHA256 + RFC3161 DigiCert/Sectigo), проверяет PE-импорты `nvcplui.exe`, целостность `[SourceDisksFiles*]` и контракты `.nvi` в `Smoke Check` (`25` оффлайн-тестов в [`tests/test_pipeline.py`](tests/test_pipeline.py)), а после установки на живую систему доступен чек-скрипт [`scripts/verify_installed.ps1`](scripts/verify_installed.ps1).

---

## Быстрая установка

1. **Скачайте актуальный установщик** (`OpenFrankenDriver_621.47_WHQL.exe`, `858 749 104` байт, `SHA256: 4C46A294B7CC45B125832B8D39B5F26A6190070174BC4295BE6B10DF30CD299E`):
   - напрямую с **[Яндекс.Диска](https://disk.yandex.ru/d/Tr1OtMxW69En1Q)**;
   - либо со страницы **[GitHub Releases](https://github.com/lnp/openfrankendriver_v1/releases)** (там же доступен подробный Changelog).
2. *(При упорной Ошибке 43 или переходе со старых/битых сборок)* Удалите предыдущий драйвер через **DDU (Display Driver Uninstaller)** в безопасном режиме Windows.
3. Запустите скачанный `OpenFrankenDriver_621.47_WHQL.exe` *(при срабатывании Windows SmartScreen нажмите «Подробнее» → «Выполнить в любом случае» — пакет подписан локальным сертификатом проекта; отключать проверку подписи драйверов и включать `testsigning` не нужно)*.
4. Пройдите мастер установки NVIDIA (сертификат доверия, графический драйвер и Win32 Панель управления ставятся автоматически; подробный журнал установки сохраняется в `C:\OpenFrankenDriver_Log\LOG.setup.exe.log`).
5. По завершении видеокарта определится без Ошибки 43, а классическая **Панель управления NVIDIA** появится в контекстном меню рабочего стола, на рабочем столе и в меню «Пуск». При желании можно сразу проверить систему скриптом [`scripts/verify_installed.ps1`](scripts/verify_installed.ps1). Удаление доступно штатно через **Параметры → Установленные приложения**.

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
   - Распакует официальный драйвер и пропатчит `Display.Driver\nv_dispi.inf` через [`scripts/inject.py`](scripts/inject.py) (устройства из [`data/devices.json`](data/devices.json) с fallback-цепочкой профилей, `RM1457588=1` с резервной секцией `[OpenFrankenDriver_RM_AddReg]`, удаление `nvpcf.inf`/`nvppc.inf` и WSL2-секций);
   - По умолчанию оставит только `nv_dispi.inf` (убрав сторонние OEM INF) и удалит WSL2-бинарники (для сохранения используйте `--keep-oem-infs` / `--keep-wsl`);
   - В режиме по умолчанию (`slim`, откат через `--full`) оставит по белому списку только нужные компоненты (`Display.Driver`, `Display.NVCPL`, `FrankenDriverCert`, `PhysX`, `HDAudio`, `NVWMI`, `MSVCRT`) и файлы EULA/Consent по ссылкам из `setup.cfg`, вырезав весь лишний блоат;
   - Пропатчит `DisplayDriver.nvi` (удаление `removeCPLInstallData`, `cplAppxPackageInstall` / `Dism.exe`, безусловная очистка конфликтующей Store NVCPL со снятием `!is*`-обёртки при сохранении `minRS1`, отключение `NGXUpdater`, добавление `_nvtopps` + `NvTopps` `DisableLoad=1`);
   - Извлечёт Win32 `nvcplui.exe` в `Display.NVCPL` (при необходимости можно указать резервный источник через `--nvcpl-source`), добавит подписанный `install_helper.exe`, проверит PE-импорты, соберёт и подпишет каталог по `CatalogFile=` (`makecat` + RFC3161 DigiCert/Sectigo);
   - Проведёт **Smoke Check** (INF, `SourceDisksFiles*`, `NV_DISP.CAT`, `setup.cfg`, запрет `bare="true"` и контракты всех `.nvi`-манифестов), приклеит динамически извлечённый 7zSD SFX-стаб `PackageLauncher.exe` (по умолчанию со встроенным `-log:C:\OpenFrankenDriver_Log -loglevel:6`, отключается через `--no-install-log`) к solid-архиву `payload.7z` (`-mx=4 -ms=on`, или `-mx=1 -ms=on` при `--fast`) и проверит финальный `.exe` через `signtool verify /pa` + `7z t`.

   Подробнее обо всех флагах (`--full`, `--keep-oem-infs`, `--keep-wsl`, `--keep-telemetry`, `--nvcpl-source`, `--pfx`, `--cer`, `--audit`, `--fast`, `--install-log`, `--no-install-log`, `--rebuild-helper`) и пошаговой ручной сборке — в [HOW_TO_BUILD.md](docs/HOW_TO_BUILD.md).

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
