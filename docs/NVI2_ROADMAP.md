# Реверс-инжиниринг `NVI2` и план развития OpenFrankenDriver v1

Этот документ фиксирует узкие места официального установщика NVIDIA (`PackageLauncher.exe` + `NVI2.DLL` / `NVI2UI.DLL` / `.nvi`-манифесты) и дальнейшие направления развития **ветки v1** (подробное описание архитектуры и сборки — в [ARCHITECTURE.md](ARCHITECTURE.md) и [HOW_TO_BUILD.md](HOW_TO_BUILD.md)).

---

## 1. Почему ветка v1 остаётся на базе `NVI2`

OpenFrankenDriver v1 сохраняет штатный установщик NVIDIA (`setup.exe` + `NVI2.DLL` + `PackageLauncher.exe`) ради нативной совместимости со штатным графом зависимостей (`VC++ Redist`, `PhysX`, `HDAudio`, опционально `NVIDIA App` через `--full`) и штатным удалением/обновлением `NVInstaller2`, не модифицируя ядровые бинарники (`nvlddmkm.sys`, DX/Vulkan/CUDA/OpenCL).

---

## 2. Где `NVI2` теряет время при старте (~1.5–3 минуты до начала установки)

Бинарный и структурный анализ `PackageLauncher.exe`, `NVI2.DLL`, `NVI2UI.DLL` и штатных манифестов выявил основные источники задержки:

1. **Однопоточный парсинг всех `.inf` внутри `Display.Driver` (десятки `.inf`, > 50 МБ):**
   До показа выбора компонентов или прогресса `NVI2.DLL` в один поток индексирует все `.inf`-файлы в каталоге `Display.Driver\`, включая десятки ноутбучных OEM-профилей (например, `nvlti.inf`). *(Решено в v1 удалением сторонних OEM INF по умолчанию.)*
2. **Однопоточная 7zSD-распаковка (`PackageLauncher.exe`):**
   Штатный стаб NVIDIA распаковывает солидный архив заметно медленнее при высоком словаре сжатия или без solid-режима (`-ms=off` дробит архив на сотни потоков). Оптимизировано флагами `-m0=LZMA2:d24 -mf=off -mx=4 -ms=on -mmt=16` (и `-mx=1 -ms=on` в режиме `--fast`).
3. **Развёртывание кэша `Installer2` и обход графа `.nvi`-манифестов:**
   Движок сканирует подпакеты из `setup.cfg`, строит дерево зависимостей, проверяет constraints/MSI-продукты и копирует кэш в `C:\Program Files\NVIDIA Corporation\Installer2`.
4. **Тяжёлый UI-стек `NVI2UI.DLL` (`MSHTML` / `AtlAxWin140` / `CLSID_WebBrowser`):**
   Отображение прогресса и форм зависит от ActiveX-контейнера Internet Explorer и внешнего `iframe` (`gfwsl.geforce.com`). *(Решено в v1 удалением `presentations.cfg` в профиле по умолчанию.)*
5. **Огромный объём `Display.Driver` за счёт Linux/WSL2-библиотек (~600 МБ):**
   В десктопном драйвере лежат `.so`-библиотеки и Linux ELF `nvidia-smi` для WSL2, что замедляет упаковку, распаковку и прогон `makecat`. *(Решено в v1 удалением WSL2-бинарников по умолчанию.)*

---

## 3. Устойчивость к новым релизам и дальнейшие планы

**Уже закрыто в архитектуре v1 для облегчения перехода на новые ветки (`625+`, `630+`, `650+`):**
- Белый список `--slim` (`SLIM_KEEP_PREFIXES`) и сохранение `NvApp\` строго по `<manifest><file>` из `setup.cfg` (не пропускает новый блоат и не теряет переименованные файлы лицензии).
- Автоматический fallback `[OpenFrankenDriver_RM_AddReg]` при переименовании `nv_miscBase_addreg*` и чтение `CatalogFile=` из `nv_dispi.inf`.
- Декларативный `RegisterNvTweak` в `src/NVCPL.nvi` и изоляция `Startup\*` на стороне `Display.Driver`.
- Диагностический `python scripts/build.py --audit`: проверка `<manifest><file>` поверх `7z l`, сводка `kept`/`stripped` подпакетов, полное покрытие `data/devices.json` и дамп `<exe>`/`<custom>` фаз `DisplayDriver.nvi` при переименовании.
- Встроенное логирование `setup.exe` (`-log:C:\OpenFrankenDriver_Log -loglevel:6` по умолчанию через `ExecuteFile`/`ExecuteParameters`, отключается через `--no-install-log`), строгая проверка `bare!="true"` в `Smoke Check` для локальных `.nvi`-субпакетов и `25` оффлайн-тестов в `tests/test_pipeline.py`.

**Дальнейшие задачи сопровождения:**
- Анализ логов `C:\OpenFrankenDriver_Log\LOG.setup.exe.log` и прогон `scripts/verify_installed.ps1` на чистых VHD-образах при выходе новых веток драйверов (`625+` / `630+` / `650+`).
- Расширение `data/devices.json` новыми Hardware ID мобильно-десктопных карт по мере появления у пользователей.
- Мониторинг через `--audit` возможных сдвигов NVIDIA: перевод NVCPL на `AddComponent` (Store SWC), разделение ресурсов NVCPL на `.mui`-папки или изменение зависимостей от `vcruntime140*`.
