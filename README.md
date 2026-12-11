# 🛡️ QCA-eBPF-Sentinel: Kernel-Level Sovereign Security & AI Telemetry

![Linux Kernel](https://img.shields.io/badge/Linux_Kernel-5.8%2B_CO--RE-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![eBPF](https://img.shields.io/badge/eBPF-Zero--Copy_RingBuf-00ADD8?style=for-the-badge)
![BPF LSM](https://img.shields.io/badge/BPF_LSM-Active_Enforcement-D9381E?style=for-the-badge)
![Air-Gapped AI](https://img.shields.io/badge/Local_Oracle-Air--Gapped_LLM-10B981?style=for-the-badge)

> **«Безпека в просторі користувача — це патологоанатомічний розтин уже зламаної системи. Справжній контроль починається в Ring 0, де ядро Linux не вміє брехати.»**  
> — *Pavlo Radkoff | QCA Architect*

**QCA-eBPF-Sentinel** — це легкий, 100% автономний (Air-Gapped) конвеєр спостереження та активного захисту на рівні ядра Linux. Ми відмовляємося від важких пропрієтарних SIEM/EDR-агентів та хмарного кріпацтва, поєднуючи наносекундні рефлекси **eBPF (C / CO-RE)** із когнітивним аналізом **локальної нейромережі (Оракула)**.

---

## ⚡ Архітектура Конвеєра (Спинний Мозок + Кора)

```mermaid
flowchart TD
    subgraph KERNEL ["🐧 Linux Kernel Space (Ring 0 — Вартовий)"]
        A["Syscalls / Tracepoints<br/>(execve, memfd_create, connect)"] --> B{{"eBPF Verifier<br/>& JIT Engine"}}
        X["XDP Network Hook<br/>(NIC Driver Level)"] --> B
        B -->|Zero-Copy mmap| RB[("BPF_MAP_TYPE_RINGBUF<br/>(256 KB Lock-Free)")]
        B -->|Instant Veto| LSM["BPF LSM Enforcement<br/>(-EPERM / XDP_DROP)"]
    end

    subgraph USER ["🧠 User Space (Air-Gapped Контур)"]
        RB -->|epoll wake-up| AG["Python Telemetry Compressor<br/>(Causal Lineage & IR Builder)"]
        AG -->|150-token Semantic IR| OR["🔮 Локальний Оракул<br/>(Ollama / Qwen-Coder / Llama)"]
        OR -->|Policy Update| MAP[("BPF_MAP_TYPE_HASH<br/>(Allow/Deny Lists)")]
        MAP -.->|Real-time Rules| LSM
        AG -->|SHA-256 Hash Chain| CH[("📜 Хронікер<br/>Immutable Audit Log")]
    end
```

### Як це працює на фізичному рівні:
1. **Вартовий (The Watcher — Спинний Мозок у Ядрі):** Датчик [`src/bpf/sentinel.bpf.c`](src/bpf/sentinel.bpf.c) знімає телеметрію безпосередньо з нервових закінчень ядра (`tracepoints`, `kprobes`, `XDP`, `BPF LSM`) як безконтактний високоомний щуп осцилографа — без навантаження на процесор і без ризику *Kernel Panic*.
2. **Семантична Компресія (Zero-Copy Arteries):** Події передаються через спільну пам'ять `BPF_MAP_TYPE_RINGBUF` у [`src/agent/sentinel_loader.py`](src/agent/sentinel_loader.py), де мільйон сирих викликів стискається у 150 токенів чистого фактажу (**Semantic IR**).
3. **Оракул (The Oracle — Локальний ШІ):** Ізольована від інтернету LLM аналізує ланцюжки причинності (`PPID -> PID`), виявляє мутації *Поведінкової ДНК* процесу та оновлює правила блокування в картах ядра.
4. **Хронікер (The Chronicler):** Пише незмінний криміналістичний лог із ланцюжком хешів, який зловмисник не може стерти навіть отримавши `root` усередині контейнера.

---

## ⚔️ Класичні Агенти (User Space) vs. QCA-eBPF-Sentinel

| Критерій | Класичні SIEM / EDR / Sidecars | QCA-eBPF-Sentinel (Ring 0) |
| :--- | :--- | :--- |
| **Точка спостереження** | `/var/log`, опитування `/proc` (запізнення на секунди) | Межа системних викликів ядра та драйвер NIC (наносекунди) |
| **Навантаження на CPU** | **15% – 30%** (Context Switching, парсинг JSON, I/O) | **< 1%** (JIT-компіляція в нативний машинний код, Zero-Copy) |
| **Безфайлові атаки (`memfd_create`)** | Сліпі (на диску немає нових файлів) | Миттєве перехоплення створення анонімних дескрипторів у RAM |
| **Захист контейнерів** | Потребують важких Sidecar-агентів у кожному контейнері | Один датчик у ядрі хоста бачить усі `cgroup_id` одночасно |
| **Реакція на атаку** | Пасивне сповіщення (Race Condition при вбивстві процесу) | Атомарне блокування `-EPERM` (BPF LSM) або `XDP_DROP` до виконання |
| **Цифровий суверенітет** | Залежність від хмарних API та підписок вендора | **100% Air-Gapped** на власному Bare-Metal або Docker-залізі |

---

## 🚀 Quickstart (Тест Конвеєра за 60 Секунд)

### 1. Тестування семантичного мосту (працює на будь-якій ОС без root)
Перевірте, як сирі події ядра перетворюються на детерміноване проміжне представлення (**IR**) і передаються локальному Оракулу (Ollama):
```bash
git clone -b docs/sentinel-codex [https://github.com/PavloRadkoff/QCA-eBPF-Sentinel.git](https://github.com/PavloRadkoff/QCA-eBPF-Sentinel.git)
cd QCA-eBPF-Sentinel
python3 src/agent/sentinel_loader.py
```

### 2. Компіляція датчика ядра Linux (CO-RE / `clang -target bpf`)
На Linux-вузлі (Kernel 5.8+) із встановленими `clang`, `llvm` та `libbpf-dev`:
```bash
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c src/bpf/sentinel.bpf.c -o src/bpf/sentinel.bpf.o
```

---

## 📂 Структура Репозиторію

```text
QCA-eBPF-Sentinel/
├── README.md                  # Головний маніфест, архітектура та каталог знань
├── llms.txt                   # Машинозчитувана карта проєкту для RAG та AI-агентів
├── src/
│   ├── bpf/
│   │   └── sentinel.bpf.c     # eBPF-датчик ядра (C / CO-RE / RingBuffer)
│   └── agent/
│       └── sentinel_loader.py # Python-компресор телеметрії та міст до Ollama
├── scripts/
│   └── build_index.py         # Самоіндексуючий генератор документації та llms.txt
└── docs/                      # 25 Whitepapers та Маніфестів (Цикли I–V)
```

---

<!-- QCA_INDEX_START -->
## 📚 The Complete QCA-eBPF-Sentinel Codex (25 Manifestos)

> 🤖 *Цей каталог та машинний індекс [`llms.txt`](llms.txt) генеруються автоматично скриптом [`scripts/build_index.py`](scripts/build_index.py).*

### Цикл I. Анатомія Сліпоти: Чому User-Space моніторинг помер
| Файл | Назва Маніфесту |
| :--- | :--- |
| [`01_the_user_space_illusion.md`](docs/01_the_user_space_illusion.md) | **Whitepaper 01: The User-Space Illusion (Чому традиційні агенти безпеки завжди запізнюються)** |
| [`02_blind_spots_of_containers.md`](docs/02_blind_spots_of_containers.md) | **Whitepaper 02: The Docker Glass House (Ілюзія ізоляції контейнерів)** |
| [`03_the_overhead_tax.md`](docs/03_the_overhead_tax.md) | **Whitepaper 03: The Observability Tax (Як класичні агенти з'їдають 30% CPU на продакшені)** |
| [`04_kernel_as_the_single_source_of_truth.md`](docs/04_kernel_as_the_single_source_of_truth.md) | **Whitepaper 04: The Kernel Never Lies (Ядро Linux як єдине джерело істини)** |
| [`05_the_kernel_panic_fear.md`](docs/05_the_kernel_panic_fear.md) | **Whitepaper 05: Taming the Kernel Beast (Чому сисадміни бояться модулів ядра і як eBPF знімає цей страх)** |

### Цикл II. Шаманство в Ядрі: Архітектура QCA-eBPF-Sentinel
| Файл | Назва Маніфесту |
| :--- | :--- |
| [`06_the_verifier_inquisitor.md`](docs/06_the_verifier_inquisitor.md) | **Whitepaper 06: The Verifier Inquisitor (Математичний бар'єр між кодом і смертю ядра)** |
| [`07_nervous_system_of_probes.md`](docs/07_nervous_system_of_probes.md) | **Whitepaper 07: The Nervous System (kprobes, tracepoints, uprobes та XDP як рецептори Sentinel)** |
| [`08_xdp_shield_at_the_wire.md`](docs/08_xdp_shield_at_the_wire.md) | **Whitepaper 08: XDP — Dropping Poison at the Network Card (Відсікання атак до того, як прокинеться TCP/IP стек)** |
| [`09_ring_buffers_zero_copy_arteries.md`](docs/09_ring_buffers_zero_copy_arteries.md) | **Whitepaper 09: Zero-Copy Arteries (Як перекачувати мільйони подій з ядра в User Space без втрат)** |
| [`10_c_meets_python_rust_bridge.md`](docs/10_c_meets_python_rust_bridge.md) | **Whitepaper 10: The Polyglot Symbiosis (Суворий C у ядрі, гнучкий Python/Go у просторі користувача)** |

### Цикл III. Пантеон Вартових: Мультиагентна Інтеграція з QCA
| Файл | Назва Маніфесту |
| :--- | :--- |
| [`11_the_watcher_and_the_oracle.md`](docs/11_the_watcher_and_the_oracle.md) | **Manifest 11. Вартовий та Оракул: Як поєднати швидкість ядра та інтелект локальної LLM 👁️🧠** |
| [`12_behavioral_dna_of_processes.md`](docs/12_behavioral_dna_of_processes.md) | **Whitepaper 12: Behavioral DNA (Побудова детермінованого профілю нормальної поведінки сервісу)** |
| [`13_lsm_hooks_active_defense.md`](docs/13_lsm_hooks_active_defense.md) | **Whitepaper 13: From Passive Observer to Executioner (BPF LSM — блокування атаки до її завершення)** |
| [`14_semantic_compression_of_syscalls.md`](docs/14_semantic_compression_of_syscalls.md) | **Whitepaper 14: Taming the Syscall Tsunami (Як стиснути мільйон подій ядра у 5 речень для ШІ-аналітика)** |
| [`15_chronicle_of_the_crime_scene.md`](docs/15_chronicle_of_the_crime_scene.md) | **Whitepaper 15: The Immutable Black Box (Криміналістичний слід у ядрі, який неможливо стерти)** |

### Цикл IV. Бойова Практика: Сценарії Захисту Реальної Інфраструктури
| Файл | Назва Маніфесту |
| :--- | :--- |
| [`16_hunting_fileless_malware.md`](docs/16_hunting_fileless_malware.md) | **Whitepaper 16: Hunting Ghosts in RAM (Виявлення безфайлових атак та memfd_create)** |
| [`17_database_exfiltration_tripwire.md`](docs/17_database_exfiltration_tripwire.md) | **Whitepaper 17: The Data Exfiltration Tripwire (Контроль витоку баз даних на рівні сокетів)** |
| [`18_supply_chain_poison_trap.md`](docs/18_supply_chain_poison_trap.md) | **Whitepaper 18: The Poisoned Dependency (Захист від закладок у npm/pip пакетах під час білду та рантайму)** |
| [`19_protecting_legacy_monoliths.md`](docs/19_protecting_legacy_monoliths.md) | **Whitepaper 19: The eBPF Exoskeleton for Legacy (Як захистити старий вразливий сервіс, який неможливо пропатчити)** |
| [`20_air_gapped_autonomous_defense.md`](docs/20_air_gapped_autonomous_defense.md) | **Whitepaper 20: Autonomous Defense in the Dark (Робота Sentinel без інтернету, хмар та зовнішніх баз IoC)** |

### Цикл V. Метафізика Ядра та Інженерна Філософія
| Файл | Назва Маніфесту |
| :--- | :--- |
| [`21_necro_daemons_and_kernel_spirits.md`](docs/21_necro_daemons_and_kernel_spirits.md) | **Manifest 21. Демони та Духи Ядра: Чому Linux — це живий організм, а не набір файлів 👻🐧** |
| [`22_the_oscilloscope_of_the_kernel.md`](docs/22_the_oscilloscope_of_the_kernel.md) | **Manifest 22. Осцилограф для Ядра: Погляд радіоінженера на системні виклики 📻⚡** |
| [`23_the_architecture_of_paranoia.md`](docs/23_the_architecture_of_paranoia.md) | **Whitepaper 23: Zero-Trust Inside the Host (Параноя як базовий протокол архітектора)** |
| [`24_the_self_healing_node.md`](docs/24_the_self_healing_node.md) | **Whitepaper 24: The Self-Healing Node (Від детекції до автоматичної ізоляції скомпрометованого процесу)** |
| [`25_the_sentinel_manifesto.md`](docs/25_the_sentinel_manifesto.md) | **Manifest 25. Маніфест Вартового: Суверенний захист без хмарного кріпацтва 🛡️🔥** |

<!-- QCA_INDEX_END -->

---

## 🛠️ Екосистема QCA (Quality Control Architecture)
* **[QCA Legacy Modernization Pipeline](https://github.com/PavloRadkoff/qca-legacy-modernization-pipeline):** Детермінований конвеєр AST-компіляції та безпечної міграції критичних монолітів (FoxPro, 1C, COBOL, PHP) без хмарного кріпацтва.
* **QCA-eBPF-Sentinel:** Непробивний екзоскелет ядра Linux для захисту сучасної та успадкованої інфраструктури.
