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
- `JNI_OnLoad` через защищённые `sub_36134`/`sub_36548` дважды проверяет целостность кода. Каждый проход хеширует первый RX-сегмент `[0x35550,0xB7FF0)`, затем нативно продолжает по защищённому сегменту `[0xC8000,0x304000)`. Схема: 4 дорожки `mix(a,w,K)=K·g(K·(a^w))`, преобразование `T`, свёртка `U^V`, сравнение с `mix(R)` для эталона `R` из `.rodata` `0x12978`/`0x129D8`. Отдельный бит флага `ctx+0x168` фиксирует, что нативный хеш вызван изнутри защищённого сегмента. Python-модель совпадает с цепочкой в Unicorn на 24/24 однобайтовых пробах. `T`, свёртка и правило флага — подгонки по машинному исполнению, не статическое доказательство. В синтетической модели несовпадение ведёт к `SVC exit_group(0xEAC)`. [Цикл](outputs/libeac-jni-text-checksum.md), [алгоритм](outputs/libeac-checksum-algorithm.md), [дополнение](outputs/libeac-checksum2-results.md).
- `libEOSSDK.so` загружает `libeac.so` через `dlopen`, находит `EOS_AntiCheatClient_GetInterface` через `dlsym` и заполняет сырой интерфейс в сервисном объекте. Публичные методы EOS проходят через отдельный слой адаптера; для десяти методов доказан условный прямой fallback к слотам сырой таблицы. [Граница EOS](outputs/libeac-eos-sdk-boundary.md), [карта методов](outputs/libeac-eos-public-method-status.md).
- Общий пролог `0xC816C` сохраняет регистры в контекст размером `0x340` байт, `X20` указывает на этот контекст; эпилог `0xC800C` восстанавливает его. Поле `ctx+0x310` сначала копирует `X0`, затем служит словом защитного состояния. При восстановлении `X0` берётся из `ctx+0x1D8`. [Слоты контекста](outputs/libeac-context-slot-semantics.md).
- Обнаружено 2 208 шлюзов вида `ADR X17; B`, 1 137 точных литеральных установок состояния и 451 кандидат в крупные защищённые обработчики. Это структурные находки, не число реально достижимых VM-опкодов. [Инвентарь](outputs/libeac-handler-inventory.json), [распознавание thunk](outputs/libeac-state-thunks.json).
- Доказаны наборы выходов для всех известных литеральных входов **448 из 451** обработчиков, то есть **1 131 из 1 137** входов. 1 029 входов имеют пары `(следующее состояние, цель)`, 102 — только набор целей. Пакетные доказательства получены символическим исполнением Hex-Rays: proofs A/B и повторная декомпиляция 32 обработчиков в IDA после исправления границ функций и `JUMPOUT` ([idaproofs](outputs/libeac-idaproofs-summary.md)). Каждый набор проверен по синтетическим выборкам и дополнительным сидам Unicorn. Не доказаны `0x197D9C` (цель зависит от данных) и по одному входу у `0x24F33C`/`0x2F568C`. Доказательства опираются на корректность Hex-Rays и на то, что записи через другие указатели не попадают в слоты контекста. [Ledger](outputs/libeac-coverage-ledger.json), [метод](outputs/libeac-proof-pipeline.md).
- Для изменяющих состояние bridge-записей доказаны выходы **18 из 18** точек на наблюдавшихся входах. `0x224B98` закрыт четырьмя парами: цель была неверно прочитана, а хеш-предикат — это обфусцированное `v166 == 0`, которое в доказательстве берётся как свободный Boolean. [Разбор](outputs/libeac-bridge-224b98-pairs.md), [семейство хеш-предикатов](outputs/libeac-hashpred-family.md).
- RTTI и регистрация задач указывают на root, memory, sandbox, integrity и hardware-ID репортёры. В ограниченных офлайн-прогонах видны обращения к `/proc/self/maps`, `/proc/self/smaps`, Magisk/su путям, Android JNI и системным свойствам. [Карта репортёров](outputs/libeac-reporter-callback-inventory.md).
- Путь отчётов (статика и синтетика): `sub_52028` создаёт пять задач. Hardware ID запускается сразу и один раз. Root/sandbox (3, 300000) и integrity/memory (8, 300000) откладываются в список `cEAC+0x1D68`; что его разбирает, не найдено. Воркер сам задачи не повторяет. Записи шифруются в два этапа. Этап 2 — вариант RC4+ с 32-байтовым случайным nonce в открытом виде, воспроизведён. Этап 1 (XOR с бегущим состоянием) не восстановлен. Транспорт: 24-байтовый заголовок с CRC-32C через EOS `AddNotifyMessageToServer`; handshake в модели работает, упаковка отчётов в v5/v6 требует реального обмена с сервером. Компаратор целостности `0x4313C` сравнивает сегменты файла и памяти и сверяет слоты импорта с `dlsym` (запись `0xB906C148`). [Pipeline](outputs/libeac-reporters-pipeline.md), [дополнение](outputs/libeac-reporters2-findings.md), [модель потоков](outputs/libeac-model2-run.md).
- В исправленной синтетической модели (RELATIVE-релокации, заглушки импортов) `JNI_OnLoad` возвращает `JNI_VERSION_1_6` после 33 757 защищённых переходов. Он создаёт 2 потока воркера и задачи репортёров. [Модель](outputs/libeac-model-jni-onload.md).
- Граница с libEOSSDK восстановлена по байтам (28/28 проверок): `BeginSession` опции `{ApiVersion=3, user, Mode}` и внутренний аргумент 0x58 байт; исходящие — `EOS_Platform_Tick`→poll `+0x08`→`sub_9B3554`→колбэки игры, SDK байты не трогает; входящие — публичный метод кладёт `{ApiVersion=1, len, Data}` в сырой слот libeac `+0x30` (`0x4B768`). [EOS transport](outputs/libeac-eos2-findings.md).
- Транспорт отчётов: 24-байтный заголовок (ver 2, flags, connection-id, seq, CRC-32C) ⊃ протокол-шифр([18-байтный конверт + тело] на запись). Этапы шифрования записи: этап 1 (keystream) внутри, этап 2 (RC4+) только «в покое» и разворачивается при flush. Протокольное соединение и установка ключа офлайн недостижимы: ключ — общий секрет DH на MODP-2048 (RFC 3526 group 14), считается в VM. [Serversim](outputs/libeac-serversim-findings.md).
- Protect/UnprotectMessage — **AES-256-GCM через mbed TLS** (подтверждено RTTI и машинным совпадением таблицы GHASH), отдельно от отчётов. Первый этап шифрования записей восстановлен: счётчик Вейля (шаг `0x206B2E6C99E77DAF`) + нелинейное 32-битное состояние (множитель `0x12FD3B7B`); закон потока ключа доказан, тело memory-записи расшифровано. [Crypto](outputs/libeac-crypto-findings.md).
- Карта объектов по RTTI (247 vtable): синглтон cEAC (`0xC29E0`, размер `0x1D88`), hydra с протоколами v5/v6, два фоновых воркера, пять репортёров, mbedtls-объекты. Планировщик: задача 0x90 байт с delay_ms/period_ms — числа 3/8 это задержка в мс, 300000 — период 5 мин; разбор отложенного списка задач офлайн недостижим. [Object map](outputs/libeac-objmap-report.md).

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
| EOS SDK и ABI | [transport](outputs/libeac-eos2-findings.md), [boundary](outputs/libeac-eos-sdk-boundary.md), [ABI](outputs/libeac-eos-getinterface-abi.md), [raw adapter](outputs/libeac-eos-raw-adapter-map.md), [session mode](outputs/libeac-eos-session-mode.md), [polling paths](outputs/libeac-eos-polling-paths.md) |
| VM/обфускация | [архитектура](outputs/libeac-vm-architecture.md), [контекст](outputs/libeac-context-slot-semantics.md), [первая формула](outputs/libeac-first-block-derivation.md), [proof pipeline](outputs/libeac-proof-pipeline.md), [coverage](outputs/libeac-coverage-ledger.json) |
| Репортёры | [object map](outputs/libeac-objmap-report.md), [crypto](outputs/libeac-crypto-findings.md), [transport](outputs/libeac-serversim-findings.md), [pipeline](outputs/libeac-reporters-pipeline.md), [inventory](outputs/libeac-reporter-callback-inventory.md), [root](outputs/libeac-root-reporter-behavior.md), [hardware ID](outputs/libeac-hardware-id-reporter.md) |
| Следующие задачи | [Roadmap](ROADMAP.md) |

`outputs/` содержит отчёты и JSON-артефакты. `work/` содержит скрипты, конфигурации доказательств и хронологические [рабочие заметки](work/eac-notes.md). Более поздние summary/ledger имеют приоритет над старыми числовыми статусами в заметках.

## Повторение локальных проверок

Python-зависимости перечислены в [requirements.txt](requirements.txt). Скрипты ожидают структуру `outputs/` и `work/` из этого репозитория; для некоторых проверок нужны отсутствующие здесь исходные выгрузки Hex-Rays (`work/ida_decompile_*`) или локальная IDA-база. Пути в скопированных скриптах заменены на корень репозитория, но это исследовательский набор, а не готовый универсальный devirtualizer. Для работы в IDA используйте настроенные `ida` MCP инструменты Codex непосредственно.

Основной вход в локальные SMT-проверки — `work/prove_parsed_handler.py` с соответствующим `work/proof_config_*.json`. Для ограниченных офлайн-прогонов — `work/devirt_probe.py`. Перед интерпретацией результата сверяйте конфигурацию, исходный псевдокод и статус в ledger.
