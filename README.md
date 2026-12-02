# android-eac-research

Исследование `libeac.so` из Fortnite Android 43.11 (ARM64). Цель репозитория — сохранить проверяемую карту Java/JNI/EOS SDK, защитного управления потоком и репортёров, а также точное состояние частичной девиртуализации. Это исследование конкретной версии, не описание всех вариантов EAC.

## Образцы

| Файл в APK | SHA-256 | Размер |
| --- | --- | ---: |
| `lib/arm64-v8a/libeac.so` | `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191` | 3 098 240 байт |
| `lib/arm64-v8a/libEOSSDK.so` | `fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0` | см. APK |
| `fortnite-43-11-0-60687381-android.apk` | `e499b9c7a559022516b96f0f0cba486f321a52b65f6c31b5eaf31aea0543c870` | см. локальный файл |

Адреса в отчётах относятся к базе IDA `0x0` для ARM64 ELF. APK, библиотеки, IDA-базы и массовые выгрузки псевдокода сюда не включены. Поместите свою проверенную копию `libeac.so` в `outputs/libeac.so`, а `libEOSSDK.so` в `work/native/libEOSSDK.so`, если запускаете скрипты, которым нужны байты образцов.

## Что установлено

- `EacInitProvider.onCreate()` загружает `eac` через `System.loadLibrary`. Экспорт `JNI_OnLoad` в `libeac.so` имеет адрес `0x355B0`; экспорт `EOS_AntiCheatClient_GetInterface` — `0x35DE0`. Java-классы EAC не объявляют собственных native-методов. [JNI path](outputs/libeac-jni-onload-extended.md).
- Цикл `JNI_OnLoad` в `0x1DEA88` — счётный проход по первому RX-сегменту `[0x35550,0xB8000)`, а не бесконечный цикл. Z3 доказывает `v682 = !v674 ∧ !(0x20 ≤ v750 ≤ 0x3F)` при `v750 = 0x89BFE1D53611BDA1·ctx[0]`; счётчик уменьшается на 32. Неизменённый код естественно выходит после 16 725 входов (Unicorn). Результат в `ctx+0x2C0/0x2D0` выбирает переход в `0x15E750`. В синтетической модели изменение одного байта внутри диапазона ведёт к `SVC` `exit_group(0xEAC)`, а прежний принудительный маршрут объясняется недосчитанной контрольной суммой. Поведение на Android не наблюдалось. [Разбор](outputs/libeac-jni-text-checksum.md), [прежняя заметка](outputs/libeac-jni-control-cycle.md).
- `libEOSSDK.so` загружает `libeac.so` через `dlopen`, находит `EOS_AntiCheatClient_GetInterface` через `dlsym` и заполняет сырой интерфейс в сервисном объекте. Публичные методы EOS проходят через отдельный слой адаптера; для десяти методов доказан условный прямой fallback к слотам сырой таблицы. [Граница EOS](outputs/libeac-eos-sdk-boundary.md), [карта методов](outputs/libeac-eos-public-method-status.md).
- Общий пролог `0xC816C` сохраняет регистры в контекст размером `0x340` байт, `X20` указывает на этот контекст; эпилог `0xC800C` восстанавливает его. Поле `ctx+0x310` сначала копирует `X0`, затем служит словом защитного состояния. При восстановлении `X0` берётся из `ctx+0x1D8`. [Слоты контекста](outputs/libeac-context-slot-semantics.md).
- Обнаружено 2 208 шлюзов вида `ADR X17; B`, 1 137 точных литеральных установок состояния и 451 кандидат в крупные защищённые обработчики. Это структурные находки, не число реально достижимых VM-опкодов. [Инвентарь](outputs/libeac-handler-inventory.json), [распознавание thunk](outputs/libeac-state-thunks.json).
- Доказаны наборы выходов для всех известных литеральных входов **48 из 451** кандидатов, то есть **128 из 1 137** входов. Из них 106 имеют пары `(следующее состояние, цель)`, 22 — только набор целей. Для 403 обработчиков есть лишь синтетические пробы. [Ledger](outputs/libeac-coverage-ledger.json), [метод доказательства](outputs/libeac-proof-pipeline.md), [обработчики `0x210718`](outputs/libeac-handler-210718-pairs.md), [`0x13F9A8`](outputs/libeac-handler-13f9a8-pairs.md), [`0x3A57C`](outputs/libeac-handler-3a57c-pairs.md), [`0x3F3C8`](outputs/libeac-handler-3f3c8-pairs.md) и [`0x1B33E0`](outputs/libeac-handler-1b33e0-pairs.md).
- Для изменяющих состояние bridge-записей доказаны выходы **17 из 18** точек на наблюдавшихся входах. `0x224B98` остаётся открытой: SMT-проверка предиката завершилась `unknown` по таймауту. [Bridge index](outputs/libeac-bridge-state-index.json), [открытый случай](outputs/libeac-bridge-2225f8-triage.md).
- RTTI и регистрация задач указывают на root, memory, sandbox, integrity и hardware-ID репортёры. В ограниченных офлайн-прогонах видны обращения к `/proc/self/maps`, `/proc/self/smaps`, Magisk/su путям, Android JNI и системным свойствам. [Карта репортёров](outputs/libeac-reporter-callback-inventory.md).

Вывод по вопросу о «VM»: контекст регистров, диспетчеризация и сильная арифметическая обфускация подтверждены. Отдельный поток байткода, выборка опкода и таблица интерпретатора пока не подтверждены. Название «Tung Tung» рассматривается как неофициальное, не как установленное имя механизма.

## Уровни доказательств

1. **Статика:** байты ELF, связи в IDA, импорты, RTTI, вызовы и локальные формулы.
2. **Локальное доказательство:** битвекторная эквивалентность/перебор для указанного блока и указанных предусловий. Набор целей может быть консервативным: это не доказательство достижимости каждой цели.
3. **Синтетический прогон:** Unicorn с искусственными JNI, libc, файлами, свойствами и контекстом. Он показывает возможный путь при заданной модели, но не поведение на устройстве.
4. **Android runtime и сервер:** в этой работе не наблюдались. Нет основания утверждать, какие проверки действительно запускаются в игре и какое решение принимает сервер.

## Навигация

| Тема | Начать здесь |
| --- | --- |
| Java/JNI | [JNI success path](outputs/libeac-jni-onload-extended.md), [RX checksum loop](outputs/libeac-jni-text-checksum.md), [computed-state cycle](outputs/libeac-jni-control-cycle.md), [failure branches](outputs/libeac-jni-onload-failure-branches.md) |
| EOS SDK и ABI | [boundary](outputs/libeac-eos-sdk-boundary.md), [ABI](outputs/libeac-eos-getinterface-abi.md), [raw adapter](outputs/libeac-eos-raw-adapter-map.md), [session mode](outputs/libeac-eos-session-mode.md), [polling paths](outputs/libeac-eos-polling-paths.md) |
| VM/обфускация | [контекст](outputs/libeac-context-slot-semantics.md), [первая формула](outputs/libeac-first-block-derivation.md), [proof pipeline](outputs/libeac-proof-pipeline.md), [coverage](outputs/libeac-coverage-ledger.json) |
| Репортёры | [inventory](outputs/libeac-reporter-callback-inventory.md), [root](outputs/libeac-root-reporter-behavior.md), [hardware ID](outputs/libeac-hardware-id-reporter.md) |
| Следующие задачи | [Roadmap](ROADMAP.md) |

`outputs/` содержит отчёты и JSON-артефакты. `work/` содержит скрипты, конфигурации доказательств и хронологические [рабочие заметки](work/eac-notes.md). Более поздние summary/ledger имеют приоритет над старыми числовыми статусами в заметках.

## Повторение локальных проверок

Python-зависимости перечислены в [requirements.txt](requirements.txt). Скрипты ожидают структуру `outputs/` и `work/` из этого репозитория; для некоторых проверок нужны отсутствующие здесь исходные выгрузки Hex-Rays (`work/ida_decompile_*`) или локальная IDA-база. Пути в скопированных скриптах заменены на корень репозитория, но это исследовательский набор, а не готовый универсальный devirtualizer. Для работы в IDA используйте настроенные `ida` MCP инструменты Codex непосредственно.

Основной вход в локальные SMT-проверки — `work/prove_parsed_handler.py` с соответствующим `work/proof_config_*.json`. Для ограниченных офлайн-прогонов — `work/devirt_probe.py`. Перед интерпретацией результата сверяйте конфигурацию, исходный псевдокод и статус в ledger.
