🛡️ Hopely

Heuristic & Dynamic AI-Powered Antivirus Scanner / Антивирусное ПО на основе эвристического и динамического ИИ-анализа
🇷🇺 Русская версия | 🇬🇧 English version

🇷🇺 ОПИСАНИЕ

Hopely — это прототип модульного антивирусного сканера для ОС Windows, объединяющий статический анализ исполняемых файлов (.exe), поведенческий мониторинг в изолированном контейнере и интеллектуальный анализ с помощью больших языковых моделей (LLM).
Проект разработан в рамках инженерно-исследовательской работы (ГБОУ ОЦ «Протон», 2026) с целью показать, как связка низкоуровневого разбора PE-файлов, сигнатурного движка YARA и нейросетей позволяет выявлять обфусцированные и неизвестные угрозы без громоздких локальных баз.

✨ ОСНОВНЫЕ ВОЗМОЖНОСТИ

• Статический анализ (static): разбор PE-заголовков, таблиц импорта API, расчёт энтропии Шеннона (выявление упаковщиков и обфускации), дизассемблирование точки входа (x86/x64) и сканирование по правилам YARA.
• Динамический анализ (dynamic): изолированный запуск проверяемого .exe-файла в ограниченном системном объекте Windows Job Object с мониторингом потоков, дочерних процессов и сетевых подключений в реальном времени.
• ИИ-анализ и скоринг (ai & models): агрегация всех технических метрик и ассемблерного листинга в нейросеть (Google Gemini или Yandex AI Studio) для оценки рисков и вынесения итогового вердикта (SAFE, SUSPICIOUS, MALICIOUS).
• Гибкий интерфейс и отчётность: графический лаунчер на tkinter, поддержка работы через командную строку (CLI) и автоматическое сохранение подробных отчётов в формате JSON.

🛠 ТЕХНИЧЕСКИЙ СТЕК

• Язык программирования: Python 3.10+ (Windows)
• Статический анализ: pefile, capstone, yara-x (с fallback на yara-python)
• Динамика и WinAPI: psutil, ctypes, subprocess
• ИИ и сеть: urllib, json (прямая интеграция с REST API Gemini и Yandex AI Studio)
• GUI и сборка: tkinter, threading, pyinstaller

📂 АРХИТЕКТУРА ПРОЕКТА

Hopely/
launcher/ - # Графический интерфейс (tkinter) и точка входа
cli/ - # Модуль запуска из командной строки
config/ - # Пороги энтропии, весов риска и настройки окружения (.env)
static/ - # Статический анализ (pefile, capstone, yara-x)
dynamic/ - # Песочница (Windows Job Object) и сбор телеметрии (psutil)
ai/ - # Формирование промптов и запросы к API нейросетей
models/ - # Логика скоринга и генерации JSON-отчётов
rules/ - # База YARA-правил и сигнатур

🚀 УСТАНОВКА И ЗАПУСК

1. Клонируйте репозиторий:bash
git clone https://github.com
cd Hopely
Use code with caution.
2. Установите зависимости:bash
pip install pefile capstone yara-x psutil
Use code with caution.
3. Настройте API-ключ нейросети:
Создайте файл .env в корне проекта (или укажите ключ прямо в интерфейсе лаунчера):env
GEMINI_API_KEY=ваш_ключ_api
Use code with caution.
4. Запустите сканер:bash
python main.py
Use code with caution.
(Для сборки в единый .exe-файл используется pyinstaller с включением директории rules/).

⚠️ ПРЕДУПРЕЖДЕНИЕ (DISCLAIMER)

Проект разработан исключительно в образовательных и исследовательских целях. Текущая версия песочницы использует изоляцию на уровне процессов ОС (Windows Job Object), а не полноценную виртуальную машину. Не запускайте реальное вредоносное ПО на основной рабочей системе и не используйте Hopely в качестве единственного средства защиты ПК.

 en DESCRIPTION

Hopely is a modular antivirus scanner prototype for Windows that combines static executable (.exe) analysis, behavioral monitoring in an isolated process container, and Large Language Model (LLM) threat evaluation.
The project demonstrates how combining low-level PE header parsing, high-speed YARA rules, and AI reasoning can detect obfuscated and zero-day threats without relying on massive local signature databases.

Hopely/
launcher/ - # Графический интерфейс (tkinter) и точка входа
cli/ - # Модуль запуска из командной строки
config/ - # Пороги энтропии, весов риска и настройки окружения (.env)
static/ - # Статический анализ (pefile, capstone, yara-x)
dynamic/ - # Песочница (Windows Job Object) и сбор телеметрии (psutil)
ai/ - # Формирование промптов и запросы к API нейросетей
models/ - # Логика скоринга и генерации JSON-отчётов
rules/ - # База YARA-правил и сигнатур


✨ KEY FEATURES

• Static Analysis (static): PE header and Import Address Table (IAT) inspection, Shannon entropy calculation (detecting packers/obfuscation), x86/x64 entry-point disassembly, and YARA signature matching.
• Dynamic Analysis (dynamic): Sandboxed execution of target .exe files inside a restricted Windows Job Object with real-time telemetry tracking (threads, child processes, and network sockets).
• AI Evaluation & Scoring (ai & models): Sends collected static metrics, disassembly listings, and behavioral telemetry to Google Gemini or Yandex AI Studio APIs to generate a risk score and final verdict (SAFE, SUSPICIOUS, MALICIOUS).
• Dual Interface & Reporting: Multi-threaded GUI built with tkinter, CLI support, and automated detailed JSON report generation.

🛠 TECH STACK

• Language: Python 3.10+ (Windows)
• Static Analysis: pefile, capstone, yara-x (fallback: yara-python)
• Dynamic & WinAPI: psutil, ctypes, subprocess
• AI & Networking: urllib, json (Gemini & Yandex AI Studio APIs)
• GUI & Packaging: tkinter, threading, pyinstaller

🚀 INSTALLATION & USAGE

1. Clone the repository:bash
git clone https://github.com
cd Hopely
Use code with caution.
2. Install required packages:bash
pip install pefile capstone yara-x psutil
Use code with caution.
3. Configure your AI API key:
Create a .env file in the root directory (or enter the key directly via the GUI):env
GEMINI_API_KEY=your_api_key_here
Use code with caution.
4. Run the application:bash
python main.py
Use code with caution.

⚠️ WARNING (DISCLAIMER)

This software is developed strictly for educational and research purposes. The current dynamic analysis module relies on OS-level process isolation (Windows Job Object) rather than a full Virtual Machine. Do not execute live malware on your host machine and do not rely on Hopely as your primary security solution.
Developed by LHOPES (2026)
