# SBOM Builder

Консольная утилита для Linux. Собирает инвентарь файлов, читает ELF и архивы ar, импортирует готовые отчёты CycloneDX и Observer, сопоставляет компоненты и выпускает документы CycloneDX 1.7. Исследуемые программы не запускаются. Поиск CVE в утилиту не входит.

## Установка на виртуальную машину

Подойдёт Debian 12 или Ubuntu 24.04 с Python 3.11 или новее. Для тестов линковки нужны компиляторы и GNU binutils. После клонирования репозитория откройте каталог с файлом pyproject.toml и выполните

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv git build-essential binutils
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
sbom-builder --version
sbom-builder --help
```

При повторном входе в оболочку активируйте окружение командой `source .venv/bin/activate`. Чтобы обновить установленную копию после правок, повторите `python -m pip install .`.

## Проверка установки

Тесты создают временные файлы и небольшие примеры ELF. Отдельная проверка агрегатора объединяет два синтетических отчёта, проверяет связь ELF с библиотекой и обнаруживает подмену входного файла.

```bash
python -m unittest discover -s sbom_builder/tests
python -m unittest sbom_builder.tests.test_aggregate_export sbom_builder.tests.test_product
```

Для первого запуска достаточно одного ELF. Пример создаёт новый временный каталог, копирует туда системный файл и дважды проверяет снимок.

```bash
work=$(mktemp -d)
mkdir "$work/input"
cp /bin/ls "$work/input/"
sbom-builder artifact-sbom --root "$work/input" --name demo --output "$work/result" --verify
python -m json.tool "$work/result/coverage.json"
echo "$work/result/bom.json"
```

Ожидается один ELF и поле `replayed: true` в выводе команды. Отсутствие системных библиотек в этом примере ожидаемо, поскольку скопирован только один файл.

## Проверка собственной сборки

Передайте каталог установленной сборки или распакованный rootfs с сохранёнными символьными ссылками. Для каждого варианта сборки используйте отдельное дерево. Каталог результата должен быть новым и находиться за пределами входного дерева.

```bash
sbom-builder artifact-sbom --root /data/stage --name sample \
  --library-dir /lib/x86_64-linux-gnu --library-dir /usr/lib/x86_64-linux-gnu \
  --output output/sample --verify
```

Пути поиска задаются внутри снимка. Замените их на каталоги вашей целевой системы. Для пакетных версий нужны файлы var/lib/dpkg/status, info/*.list и info/*.md5sums в снимке. Полная версия пакета привязывается к библиотеке при однозначном владельце и совпадении контрольной суммы.

| Файл | Содержимое |
|---|---|
| bom.json | Компоненты, SHA-256 и зависимости |
| manifest.json | Пути, сведения ELF, результаты поиска библиотек и сведения о пакетах |
| coverage.json | Число ELF, прямых требований, найденных файлов и ошибок |

Проверьте несколько ELF независимо при помощи `readelf -dW /data/stage/bin/sample`. Каждое имя NEEDED должно присутствовать в требованиях соответствующего файла. Статус modelled означает совпадение по модели поиска. Динамическая загрузка плагинов, кеш загрузчика и окружение реального процесса могут изменить фактический состав.

## Агрегация нескольких источников

1. Импортируйте готовые отчёты командой `import-files`, передавая отдельный параметр `--sbom` для каждого файла. Для анализа бинарников используйте `analyze-binaries`, для карт GNU ld — `analyze-link-map`.
2. Объедините сохранённые запуски через `resolve-components`. Входной каталог описан в [схеме Resolver](sbom_builder/resolver/schemas/resolver.schema.json). Сохраняйте границы окружений и сборок.
3. Для `export-cyclonedx` передайте каталог проверенных запусков через `--catalog` и привязку каталогов ELF через `--binary-profile`. [Исполняемый пример](sbom_builder/tests/test_aggregate_export.py) показывает создание входов, расчёт хеша дерева Resolver и проверку экспорта с нуля.
4. Для объединения модулей передайте `aggregate-product` профиль с полями name и modules. Каждый модуль ссылается на экспорт предыдущего шага. Пути root и export отсчитываются от файла профиля. report_sha256 вычисляется командой `sha256sum /data/export/run-id/export-report.json`. Значение environment должно совпадать с environment_id выбранного контекста экспорта.

Пример структуры profile.json для одного модуля

```json
{
  "name": "demo",
  "modules": {
    "sample": {
      "export": "/data/export/run-id",
      "report_sha256": "<SHA-256 export-report.json>",
      "environment": "build-release",
      "root": "/data/build",
      "include": ["/bin/", "/lib/"]
    }
  }
}
```

```bash
sbom-builder aggregate-product --profile profile.json --output output/demo --verify
```

Каждый ключ modules должен совпадать с именем проекта в его экспорте. Профиль выбирает точные пути или префиксы каталогов с завершающим слешем. Для примера выше результат содержит modules/sample.cdx.json, demo.preview.cdx.json, quality.json и report.json. Без снимка поставки общий документ описывает выбранные сборки. Повторяемость и корректность схемы не доказывают полноту поставки.

Входные данные и результаты могут содержать пути, названия пакетов и параметры сборок. Храните их отдельно от исходного кода. Все команды поддерживают `--help`.
