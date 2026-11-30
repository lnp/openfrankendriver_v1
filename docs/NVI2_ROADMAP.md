# Архитектура, узкие места и план развития OpenFrankenDriver v1 (`NVI2`)

Этот документ фиксирует технические результаты анализа официального установщика NVIDIA (`PackageLauncher.exe` + `NVI2.DLL` / `NVI2UI.DLL` / `.nvi`-манифесты) и основные направления развития **ветки v1** (классический установщик NVIDIA с минимальными точечными модификациями).

---

## 1. Почему ветка v1 остаётся на базе `NVI2`

OpenFrankenDriver v1 использует штатный установщик NVIDIA (`setup.exe` + `NVI2.DLL` + `NVI2UI.DLL`) и встроенный 7zSD SFX (`PackageLauncher.exe`), добавляя только:
1. Патч `Display.Driver\nv_dispi.inf` (`scripts/inject.py` + `data/devices.json`): внедрение HWID видеокарт-мутантов и флага `HKR,,RM1457588,%REG_DWORD%,1` (обход Error 43 без патча `nvlddmkm.sys`).
2. Два лёгких `.nvi`-субпакета:
   - `FrankenDriver\FrankenDriver.nvi` — импорт локального сертификата в `Root`, `CA`, `TrustedPublisher` через `certutil.exe`;
   - `Display.NVCPL\NVCPL.nvi` + `src/install_helper.c` (`install_helper.exe`) — развёртывание классической Win32 Панели управления (`nvcplui.exe`) из `Display.Driver\NVCPL\*.appx` без Microsoft Store и интернета.
3. Точечные патчи `Display.Driver\DisplayDriver.nvi`:
   - отключение фазы `removeCPLInstallData`, которая при установке сносила Win32 `nvcplui.exe`;
   - удаление XML-записей `NVCPL\*` и фазы `cplAppxPackageInstall` (`Dism.exe`);
   - добавление фазы `disableNvtoppsSSDBug` (`DisableLoad=1` для `_nvtopps` и `NvTopps`, если не передан `--keep-telemetry`).
4. Оригинальные ядровые файлы (`nvlddmkm.sys`, Vulkan/DX/CUDA/OpenCL) **не модифицируются**; пересобирается и подписывается `Display.Driver\nv_disp.cat` (`makecat` + RFC3161) и итоговый `.exe`.

Преимущество такого подхода: максимальная совместимость со штатным графом зависимостей NVIDIA (VC++ Redist, PhysX, HDAudio, опционально NVIDIA App без `--slim`, штатный `NVInstaller2` uninstall/upgrade) и минимальный объём собственного поддерживаемого кода.

---

## 2. Где `NVI2` теряет время при старте (~1.5–3 минуты до начала установки)

Бинарный и структурный анализ `PackageLauncher.exe`, `NVI2.DLL`, `NVI2UI.DLL` и штатных манифестов выявил основные источники задержки:

1. **Однопоточный парсинг всех `.inf` внутри `Display.Driver` (43 `.inf`, > 50 МБ):**
   До показа выбора компонентов или прогресса `NVI2.DLL` в один поток индексирует все `.inf`-файлы в каталоге `Display.Driver\`, включая десятки ноутбучных OEM-профилей (например, `nvlti.inf` ~14.8 МБ).
2. **Однопоточная 7zSD-распаковка (`PackageLauncher.exe`):**
   Штатный стаб NVIDIA распаковывает солидный архив ощутимо медленнее многопоточного декодера при высоком словаре сжатия (частично ускорено флагами `-m0=LZMA2:d24 -mf=off -mx=4 -ms=on -mmt=16`).
3. **Развёртывание кэша `Installer2` и обход графа `.nvi`-манифестов:**
   Движок сканирует подпакеты из `setup.cfg`, строит дерево зависимостей, проверяет constraints/MSI-продукты и копирует кэш в `C:\Program Files\NVIDIA Corporation\Installer2`.
4. **Тяжёлый UI-стек `NVI2UI.DLL` (`MSHTML` / `AtlAxWin140` / `CLSID_WebBrowser`):**
   Отображение прогресса и форм зависит от ActiveX-контейнера Internet Explorer и внешнего `iframe` (`gfwsl.geforce.com`).
5. **Огромный объём `Display.Driver` за счёт Linux/WSL2-библиотек (~610–640 МБ):**
   В десктопном драйвере лежат `.so`-библиотеки и Linux ELF `nvidia-smi` для WSL2, что замедляет упаковку, распаковку и прогон `makecat`.

---

## 3. Что уже реализовано в v1 и куда развивать проект дальше

### Уже сделано (`621.40.1 WHQL`)
- Удаление Store AppX и `cplAppxPackageInstall` (`Dism.exe`) из `DisplayDriver.nvi` и каталога `Display.Driver\NVCPL`.
- Отключение `removeCPLInstallData` + автономная `Display.NVCPL` через `install_helper.c`.
- Защита SSD от телеметрии `_nvtopps` (`disableNvtoppsSSDBug`).
- Временная распаковка `.dl_` / `.ex_` / `.sy_` при генерации `nv_disp.cat` (исправление ошибки `0xE000024B`) и дедупликация `<HASH>`-тегов.
- Опция `--slim` (удаление `NvApp` / `ShadowPlay` / `FrameViewSDK` / `NvTelemetry` / `NvContainer` / `NvVAD` / `PPC` с сохранением EULA).
- Динамическое извлечение 7zSD-стаба из оригинального `PackageLauncher.exe` (работает через `pefile` или бинарный fallback).

### Приоритетные направления дальнейшего развития v1
1. **Радикальное ускорение старта `NVI2` (главная гипотеза исследования):**
   - Добавить опцию `--desktop-only`: удаление лишних OEM/ноутбучных `.inf` из `Display.Driver` (кроме `nv_dispi.inf` и опционально нужных подсемейств, предварительно перенося недостающие мутанты). Сокращение числа `.inf` с ~43 (>50 МБ) до нескольких штук должно резко сократить 1.5–3-минутный однопоточный парсинг в `NVI2.DLL`.
   - Вырезать WSL2-библиотеки (`*.so`, `nvidia-smi` без `.exe`, ссылки на `nv_disp*`/WSL2 в INF) с опцией `--keep-wsl`, что уменьшит пакет на ~610–640 МБ, ускорит распаковку и `makecat`.
   - Проверить конфигурацию `setup.cfg`, флаги запуска `setup.exe` / строки ресурсов `PackageLauncher.exe` и `NVI2.DLL` (`--slim` vs удаление лишних `<sub-package>`/кэширования `Installer2`, отключение сетевого `iframe` в UI-ресурсах или `0000.ui.forms`, влияние `.nvi`-атрибутов `preserveCache="false"` / `constraints`).
2. **Укрепление парсера INF и устойчивости к новым релизам NVIDIA (> `621.40`):**
   - Поддержка автодетекта кодировки INF (`UTF-16LE` с/без BOM, `UTF-8 BOM`, `latin1`), многострочных переносов `\`, корректной вставки строк строго внутрь `[Strings]` и динамического поиска таблиц моделей через `[Manufacturer]`.
   - Защита от `CopyINF` с кавычками и удаления `nvppc.inf` при `--slim`, проверка PE-импортов извлечённых файлов `Display.NVCPL` и поддержка будущих `.msix` / `.msixbundle`.
   - Проверка коллизий HWID мутантов с ноутбучными OEM INF (`nvlti.inf`, `nvaci.inf` и др.) и превентивный аудит новых фаз в `DisplayDriver.nvi` / `HDAudio.nvi` / `PhysX.nvi`.
3. **Расширение `data/devices.json` и автоматические unit-тесты:**
   - Покрыть `scripts/inject.py` и `scripts/build.py` оффлайн-тестами `unittest` на синтетических `.inf` / `.nvi` / `.appx`, чтобы проверка новых версий драйвера NVIDIA проходила за секунды до сборки `.exe`.
