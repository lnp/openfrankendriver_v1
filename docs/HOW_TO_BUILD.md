# Руководство: как модифицировать оригинальный драйвер NVIDIA

Данное руководство подробно описывает процесс модификации любого официального драйвера NVIDIA для поддержки десктопных видеокарт-мутантов (RTX 3070m, RTX 3060m и др.).

---

## 1. Подготовка окружения

Для сборки модифицированного пакета потребуются:
- **Операционная система**: Windows 10 или Windows 11 (64-bit).
- **Python**: версия 3.10 или выше. Установите библиотеку `pefile`:
  ```cmd
  pip install pefile
  ```
- **7-Zip**: архиватор, установленный по стандартному пути (`C:\Program Files\7-Zip\7z.exe`).
- **Windows SDK**: необходим для системных утилит `makecat.exe` и `signtool.exe` (входит в состав Windows 10/11 SDK или Visual Studio).
- **Исходный чистый драйвер NVIDIA**: официальный установщик DCH WHQL с [сайта NVIDIA](https://www.nvidia.com/Download/index.aspx).

---

## 2. Способ А: Автоматическая сборка скриптом (Быстро и надёжно)

В репозитории подготовлен мастер-скрипт `scripts/build.py`, который выполняет все операции автоматически в один клик.

### Команда запуска:
```cmd
python scripts/build.py --nvidia-exe "C:\Path\To\official-nvidia-dch-whql.exe"
```
Если флаг `--nvidia-exe` не передан, скрипт автоматически выберет самый свежий официальный установщик NVIDIA в корне репозитория или текущем рабочем каталоге.

### Дополнительные флаги (при необходимости):
- `--output "C:\Path\To\MyDriver.exe"` — путь и имя выходного готового `.exe`.
- `--work-dir "C:\Path\To\Temp"` — временный каталог для распаковки и промежуточных артефактов (по умолчанию `build_temp/` в корне репозитория).
- `--pfx "C:\Path\To\cert.pfx"` — путь к существующему сертификату подписи (для кастомного `--pfx` его `.cer` должен быть предварительно установлен в хранилище `Root` сборочной машины для прохождения `signtool verify /pa`). Если флаг опущен и локальный ключ отсутствует, скрипт автоматически сгенерирует доверенный сертификат через `scripts/create_cert.ps1` (требуются права Администратора).
- `--cer "C:\Path\To\cert.cer"` — путь к публичному сертификату `.cer` для субпакета `FrankenDriverCert` (если имя `.cer` не совпадает с `.pfx`).
- `--pfx-pass "1234"` — пароль от PFX-сертификата (по умолчанию `1234`).
- `--seven-zip`, `--signtool`, `--makecat` — явные пути к `7z.exe`, `signtool.exe` и `makecat.exe`, если они установлены в нестандартном месте.
- `--full` — собрать полный пакет с NVIDIA App / Overlay / ShadowPlay / FrameViewSDK и онлайн-презентациями (по умолчанию включён быстрый облегчённый профиль по белому списку `SLIM_KEEP_PREFIXES`: оставляются `Display.Driver`, `Display.NVCPL`, `FrankenDriverCert`, `PhysX`, `HDAudio`, `NVWMI`, `MSVCRT` и файлы согласий по ссылкам `<manifest>` из `setup.cfg`, а весь прочий блоат вырезается автоматически; `_nvtopps` / `NGXUpdater` остаются отключёнными без `--keep-telemetry`).
- `--keep-oem-infs` — оставить все сторонние OEM/ноутбучные `.inf` файлы в `Display.Driver` (включая `PPC`/`NVPCF` и `WSL2` для валидности непатченных OEM-секций; по умолчанию остаётся только `nv_dispi.inf` с десктопными картами и мутантами).
- `--keep-wsl` — оставить Linux/WSL2-библиотеки (`.so` и ELF-бинарники) в `Display.Driver` (по умолчанию вырезаются для ускорения распаковки и установки).
- `--keep-telemetry` — оставить фоновый плагин `_nvtopps` и сетевой `NGXUpdater` активными.
- `--nvcpl-source "C:\Path\To\NVCPL_or_appx"` — резервный источник классической Win32-панели (`nvcplui.exe`, `nvcpluir.dll`, `nvImage.dll`, `EULA.txt`), если в новом пакете NVIDIA штатный AppX изменится.
- `--strict-profiles` — падать с ошибкой, если любой донорский профиль из `data/devices.json` отсутствует в `nv_dispi.inf` (по умолчанию используется мягкий пропуск устаревших профилей после проверки fallback-цепочки).
- `--audit` — быстрый pre-flight аудит нового установщика NVIDIA (без перепаковки `.7z` и подписи) с учётом переданных флагов (`--full`, `--keep-*`, `--nvcpl-source`, `--strict-profiles`): проверяет `setup.cfg` (включая проверку `<manifest><file>` поверх `7z l` и список `kept`/`stripped` подпакетов), фазы `DisplayDriver.nvi` (с дампом фаз при переименовании и сканером необработанных Store/NGX-фаз), таблицы `[Manufacturer]` в `nv_dispi.inf`, статистику покрытия `data/devices.json`, маркеры `nvxdapix`, предупреждение о секции `Startup\`, извлечение `NVCPL` и PE-импорты.
- `--rebuild-helper` — пересобрать `src/install_helper.exe` из `src/install_helper.c` через `src/build_helper.bat` (по умолчанию используется предсобранный `src/install_helper.exe`; если `install_helper.c` новее, выводится предупреждение с напоминанием передать `--rebuild-helper`).
- `--fast` — быстрая упаковка `7z` (`-mx=1 -ms=on`) для локальных тестов на VHD/ВМ (solid-блок сохранён, чтобы распаковка оставалась быстрой).
- `--install-log [DIR]` — каталог подробного логирования `setup.exe` (`-log:<dir> -loglevel:6` через SFX-загрузчик; по умолчанию включено и пишет в `C:\OpenFrankenDriver_Log`).
- `--no-install-log` — отключить встроенное логирование `setup.exe` в SFX-загрузчике.

### Оффлайн-тесты и проверка после установки:
```cmd
python -m unittest discover -s tests -v
```
После установки сборки на тестовой Windows (VHD/ВМ) можно за несколько секунд проверить видеокарту (отсутствие Error 43), службу контейнера, выживаемость `nvcplui.exe`, ключи реестра и отсутствие Store NVCPL скриптом [`scripts/verify_installed.ps1`](../scripts/verify_installed.ps1).

Скрипт самостоятельно распакует архив, динамически определит секции в `nv_dispi.inf`, сгенерирует рекурсивный каталог по `CatalogFile=` (`nv_disp.cat`), подпишет его со штампом времени RFC3161 (DigiCert с резервом на Sectigo), интегрирует Win32 Панель управления с предсобранным (или пересобранным при `--rebuild-helper`) `src/install_helper.exe`, проверит PE-импорты, выполнит встроенный **Smoke Check** (INF, каталог безопасности, зависимости и манифесты `setup.cfg`, модифицированные `.nvi`) и упакует монолитный самораспаковывающийся инсталлятор (`-mx=4`).

---

## 3. Этапы пайплайна сборки (краткая схема)

> Для рабочей сборки всегда используйте [`scripts/build.py`](../scripts/build.py) — вручную легко забыть обнулить `IMAGE_DIRECTORY_ENTRY_SECURITY` или рассинхронизировать каталог безопасности.

1. **Распаковка:** `7z x` официального установщика во временный каталог (`build_temp/driver_unpacked`).
2. **Патчинг INF ([`scripts/inject.py`](../scripts/inject.py)):** автоопределение кодировки и таблиц `[Manufacturer]`, инъекция устройств из `data/devices.json`, гарантия `RM1457588=1` (через достижимую `AddReg` или `[OpenFrankenDriver_RM_AddReg]`), защита `Parameters\Global\Startup\*`, опциональная очистка `CopyINF`, OEM `.inf` и WSL2-директив/бинарников.
3. **Манифесты и `--slim`:** патчинг `DisplayDriver.nvi` (удаление `removeCPLInstallData` / Store AppX / `NGXUpdater`, снятие `!is*`-фильтра при сохранении `minRS1`, добавление `disableNvtoppsSSDBug`) + обрезка `setup.cfg` и каталогов по белому списку с сохранением `<manifest><file>` в `NvApp\`.
4. **Интеграция субпакетов:** генерация `FrankenDriverCert` (`FrankenDriver.nvi` + `.cer`) и `Display.NVCPL` (`nvcplui.exe` + подписанный `install_helper.exe` + декларативные `App Paths` / контекстное меню / `RegisterNvTweak`), проверка PE-импортов.
5. **Каталог безопасности и Smoke Check:** временная распаковка `.dl_`/`.ex_`/`.sy_` через `expand`, сборка и RFC3161-подпись каталога по `CatalogFile=` (`makecat` + `signtool`), полная проверка консистентности до упаковки.
6. **Упаковка и подпись SFX:** извлечение чистого стаба `PackageLauncher.exe` (обнуление `IMAGE_DIRECTORY_ENTRY_SECURITY` против `0xc0000005` + встроенный `-log:C:\OpenFrankenDriver_Log -loglevel:6` по умолчанию при отсутствии `--no-install-log`), сжатие `payload.7z` (`-m0=LZMA2:d24 -mf=off -mx=4 -ms=on`, или `-mx=1 -ms=on` при `--fast`), склейка и проверка `signtool verify /pa` + `7z t`.
