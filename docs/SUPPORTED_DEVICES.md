# Поддерживаемые видеокарты

Единый источник правды по всем поддерживаемым мутантам, профилям доноров и цепочкам fallback — [`data/devices.json`](../data/devices.json) (**70 конфигураций**, **12 логических профилей**).

Для каждого устройства из базы при сборке автоматически применяются:
- Привязка Hardware ID к активным секциям таблиц `[Manufacturer]` в `nv_dispi.inf` (строковые имена токенов в `[Strings]` вычисляются автоматически);
- Аппаратный обход «Ошибки 43» (`HKR,,RM1457588,%REG_DWORD%,1`) через достижимую `AddReg`-секцию или автоматическую fallback-секцию `[OpenFrankenDriver_RM_AddReg]`;
- Сохранение корректного имени модели в Диспетчере устройств и утилитах мониторинга.

| Архитектура | Профили в `data/devices.json` | Устройств | Примеры моделей |
|:---|:---|---:|:---|
| **Turing** | `turing_geforce`, `turing_quadro_mobile`, `turing_gtx` | 21 | RTX 2080/2070/2060 (m/Super), RTX 2050, Quadro RTX 3000, GTX 1660m Ti |
| **Ampere** | `ampere_geforce`, `ampere_rtx3050`, `ampere_workstation` | 32 | RTX 3080m Ti/3080m/3070m/3060m/3050m, RTX A1000m–A5500m |
| **Ada Lovelace** | `ada_geforce_high`, `ada_geforce_mid`, `ada_workstation_high`, `ada_workstation_mid` | 13 | RTX 4090m/4080m/4070m/4060m/4050m, RTX 2000–5000 Ada Laptop |
| **Blackwell** | `blackwell_geforce`, `blackwell_workstation` | 4 | RTX 5090m/5080m/5060m, RTX PRO 5000 Blackwell Laptop |

> Полный список `PCI\VEN_10DE&DEV_*` и маппинг доноров см. в [`data/devices.json`](../data/devices.json). Проверить покрытие новой версии драйвера перед сборкой можно командой `python scripts\build.py --audit`.
