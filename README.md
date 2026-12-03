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
- `JNI_OnLoad` через защищённые `sub_36134`/`sub_36548` проверяет целостность кода. Каждая функция проходит один раз по первому RX-сегменту `[0x35550,0xB7FF0)` (циклы `0x1DEA88`, `0x295090`, по 16 725 итераций) и один раз нативно по защищённому сегменту `[0xC8000,0x304000)` (`0x36BD8`/`0x36C9C`). Алгоритм — 4 независимые 64-битные дорожки с мультипликативным перемешиванием; Python-модель совпадает с Unicorn. Эталоны лежат в `.rodata` `0x12978`/`0x129D8`, сравнение — в `0x15E750` и `0x1F9094`. В синтетической модели изменённый байт ведёт к memset и `SVC exit_group(0xEAC)`. Z3 доказывает условие выхода `v682 = !v674 ∧ !(0x20 ≤ v750 ≤ 0x3F)`. [Цикл](outputs/libeac-jni-text-checksum.md), [алгоритм](outputs/libeac-checksum-algorithm.md).
- `libEOSSDK.so` загружает `libeac.so` через `dlopen`, находит `EOS_AntiCheatClient_GetInterface` через `dlsym` и заполняет сырой интерфейс в сервисном объекте. Публичные методы EOS проходят через отдельный слой адаптера; для десяти методов доказан условный прямой fallback к слотам сырой таблицы. [Граница EOS](outputs/libeac-eos-sdk-boundary.md), [карта методов](outputs/libeac-eos-public-method-status.md).
- Общий пролог `0xC816C` сохраняет регистры в контекст размером `0x340` байт, `X20` указывает на этот контекст; эпилог `0xC800C` восстанавливает его. Поле `ctx+0x310` сначала копирует `X0`, затем служит словом защитного состояния. При восстановлении `X0` берётся из `ctx+0x1D8`. [Слоты контекста](outputs/libeac-context-slot-semantics.md).
- Обнаружено 2 208 шлюзов вида `ADR X17; B`, 1 137 точных литеральных установок состояния и 451 кандидат в крупные защищённые обработчики. Это структурные находки, не число реально достижимых VM-опкодов. [Инвентарь](outputs/libeac-handler-inventory.json), [распознавание thunk](outputs/libeac-state-thunks.json).
- Доказаны наборы выходов для всех известных литеральных входов **416 из 451** обработчиков, то есть **1 072 из 1 137** входов. 974 входа имеют пары `(следующее состояние, цель)`, 98 — только набор целей. 368 обработчиков доказаны пакетно символическим исполнением Hex-Rays (`work/proofsA_symexec.py`, `work/proofsB_symexec.py`). Каждый набор проверен по синтетическим выборкам и дополнительным сидам Unicorn и сверен с ручными доказательствами (противоречий нет). Оставшиеся 35 обработчиков не доказаны: `JUMPOUT` в Hex-Rays, нет дампа, цель зависит от контекста, таймаут. Доказательства опираются на корректность Hex-Rays и на то, что записи через другие указатели не попадают в слоты контекста. [Ledger](outputs/libeac-coverage-ledger.json), [proofs A](outputs/libeac-proofsA-batch.md), [proofs B](outputs/libeac-proofsB-summary.md), [метод](outputs/libeac-proof-pipeline.md).
- Для изменяющих состояние bridge-записей доказаны выходы **18 из 18** точек на наблюдавшихся входах. `0x224B98` закрыт четырьмя парами: цель была неверно прочитана, а хеш-предикат — это обфусцированное `v166 == 0`, которое в доказательстве берётся как свободный Boolean. [Разбор](outputs/libeac-bridge-224b98-pairs.md), [семейство хеш-предикатов](outputs/libeac-hashpred-family.md).
- RTTI и регистрация задач указывают на root, memory, sandbox, integrity и hardware-ID репортёры. В ограниченных офлайн-прогонах видны обращения к `/proc/self/maps`, `/proc/self/smaps`, Magisk/su путям, Android JNI и системным свойствам. [Карта репортёров](outputs/libeac-reporter-callback-inventory.md).
- Путь отчётов (статика и синтетика): пять репортёров (hardware ID 70, root 71, memory 72, sandbox 73, integrity 74) ставятся в фоновый воркер и выполняются периодически. Записи состоят из 64-байтовых блоков с тегом типа и зашифрованным телом. Они собираются в общую очередь `0xC2A30` и уходят через EOS `AddNotifyMessageToServer`, то есть по соединению игры; своих сокетов для этого libeac не открывает. Сериализация в пакеты v5/v6, шифр и открытый текст не восстановлены. [Pipeline](outputs/libeac-reporters-pipeline.md).
- В исправленной синтетической модели (RELATIVE-релокации, заглушки импортов) `JNI_OnLoad` возвращает `JNI_VERSION_1_6` после 33 757 защищённых переходов. Он создаёт 2 потока воркера и задачи репортёров. [Модель](outputs/libeac-model-jni-onload.md).

Вывод по вопросу о «VM»: это **не байткодовая VM**, а уплощение управления (control-flow flattening) нативных ARM64-функций. 63 защищённые функции нарезаны на прямолинейные блоки; регистры хранятся в контексте `0x340` (`X20`), а слово `ctx+0x310` выбирает следующий блок. В зависимости от перехода оно хранит ключ блока, адрес вызываемой функции, цель хвостового перехода или смещение SP. Потока байткода, выборки опкода и таблицы диспетчеризации нет. 444/451 обработчиков привязаны к исходной функции; есть прототип lifter для `JNI_OnLoad`. [Архитектура](outputs/libeac-vm-architecture.md), [lifted JNI_OnLoad](outputs/libeac-vm-jni-onload-lifted.md). Название «Tung Tung» рассматривается как неофициальное, не как установленное имя механизма.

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
| VM/обфускация | [архитектура](outputs/libeac-vm-architecture.md), [контекст](outputs/libeac-context-slot-semantics.md), [первая формула](outputs/libeac-first-block-derivation.md), [proof pipeline](outputs/libeac-proof-pipeline.md), [coverage](outputs/libeac-coverage-ledger.json) |
| Репортёры | [pipeline](outputs/libeac-reporters-pipeline.md), [inventory](outputs/libeac-reporter-callback-inventory.md), [root](outputs/libeac-root-reporter-behavior.md), [hardware ID](outputs/libeac-hardware-id-reporter.md) |
| Следующие задачи | [Roadmap](ROADMAP.md) |

`outputs/` содержит отчёты и JSON-артефакты. `work/` содержит скрипты, конфигурации доказательств и хронологические [рабочие заметки](work/eac-notes.md). Более поздние summary/ledger имеют приоритет над старыми числовыми статусами в заметках.

## Повторение локальных проверок

Python-зависимости перечислены в [requirements.txt](requirements.txt). Скрипты ожидают структуру `outputs/` и `work/` из этого репозитория; для некоторых проверок нужны отсутствующие здесь исходные выгрузки Hex-Rays (`work/ida_decompile_*`) или локальная IDA-база. Пути в скопированных скриптах заменены на корень репозитория, но это исследовательский набор, а не готовый универсальный devirtualizer. Для работы в IDA используйте настроенные `ida` MCP инструменты Codex непосредственно.

Основной вход в локальные SMT-проверки — `work/prove_parsed_handler.py` с соответствующим `work/proof_config_*.json`. Для ограниченных офлайн-прогонов — `work/devirt_probe.py`. Перед интерпретацией результата сверяйте конфигурацию, исходный псевдокод и статус в ledger.
