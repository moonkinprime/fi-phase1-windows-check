# Инструкция: проверка и установка зависимостей Фазы 1 (редакция 7.3, 20.12.2026)

**Выполнять только после твоего отдельного «да» на установку.** До этого ничего из этого файла не запускается: ни проверки, ни скачивания.

Выбрано: Python 3.14.11 (вариант B, 17.12 20:08), Node 24.18.1 (официальный, с npm 11.16.0), lock-файлы `requirements-py314.lock` и `package-lock.json` (не менялись с редакции 5).

Что изменилось в редакции 7.3 против редакции 7.2 (независимый аудит 18.12, 21:45):

1. **Реестр читается только через Win32 API с проверкой кода каждой операции** (`RegOpenKeyEx`, `RegEnumKeyEx`, `RegEnumValue`, `RegQueryValueEx`; класс `FiReg73`, его компилирует сам Windows PowerShell командой `Add-Type`, без загрузок). Найдено на VM: в 7.2 `.NET RegistryKey.OpenSubKey` на ключе, удалённом во время чтения (код 1018), возвращал `$null`, то есть «ключа нет», а `GetValue` на любой ошибке молча отвечал «значения нет». Теперь «ключа нет» = только коды 2 и 3, «значения нет» = только код 2, конец списка = только код 259; любой другой код (5, 1018, 87, ошибки реестра и ввода-вывода, неизвестные) = СТОП с номером кода. Через эти функции идут `Find-Python314`, `RegState` (снимок реестра теперь тоже через API, а не `Get-ChildItem -Recurse` + `GetValue`), `ProductList`, `Assert-NetEnv` и чтение постоянных переменных окружения (`EnvRegStrict` вместо `[Environment]::GetEnvironmentVariable`: везде одно и то же строгое чтение с номером кода ошибки).
2. **Ранняя остановка шага 0 пишется в корень `D:\crypto_platform`** (подкаталогов нет; если папки нет, её создаёт .NET). Если записать не удалось, причина ошибки записи добавляется к тексту остановки и выводится на экран через `[Console]` (не командами PowerShell, их мог подменить профиль). В 7.2 ошибка записи глушилась `catch { }`.
3. **WinHTTP Advanced Proxy проверен отдельно.** На VM `netsh winhttp set advproxy` для `user` пишет те же значения `Internet Settings` и блобы `Connections` в HKCU, для `machine` то же в HKLM (и WOW6432Node) и политику `ProxySettingsPerUser=0`; 7.2 это уже видела (доказательство в отчёте). Добавлены два независимых источника: API WinHTTP (`WinHttpGetIEProxyConfigForCurrentUser`, `WinHttpGetDefaultProxyConfiguration`, ошибка = СТОП) и `netsh winhttp show advproxy` (по подписанному `netsh.exe` из системной папки; код не 0, нет JSON или полей = СТОП). Сам `netsh show advproxy` не fail-closed: когда чтение реестра закрыто, он не сообщает об ошибке (код 0), поэтому он только дополняет чтение реестра, а не заменяет его.
4. Команды `Add-Type` и `ConvertFrom-Json` добавлены в список проверяемых команд PowerShell, `RegTreeStrict` и `EnvRegStrict` в список функций инструкции.

Что изменилось в редакции 7.2 против редакции 7.1 (дополнительный аудит 18.12, 18:28):

1. **Проверка `-NoProfile` и перехватов поиска команд стоит в самом начале шага 0**, до `Set-Location`, `Get-Date`, `LogW` и `Log` (в 7.1 она шла после них, и функции профиля с этими именами успели бы выполниться). До конца проверки используются только операторы языка и методы .NET; без `-NoProfile` блок сразу останавливается, причина пишется в `install_log_*_STOP.txt` тоже через .NET. Разбор командной строки повторяет `powershell.exe`: параметры только до первого слова-не-параметра или до `-Command`/`-File`/`-EncodedCommand`, неоднозначное или неизвестное слово = конец разбора (лишняя остановка вместо ложного «без профиля»).
2. **Поиск следов Python 3.14 строгий (fail-closed).** В 7.1 папки `Package Cache` и папки по умолчанию читались с `-ErrorAction SilentlyContinue`, а ветки реестра проверялись `Test-Path`: папка, которую прочитать не дали, выглядела пустой (проверено на Windows VM: `Get-Item 'папка\Python314*'` в папке без права чтения молча возвращает 0 элементов). Теперь реестр читается через .NET (`RegSubKeysStrict`, `RegValuesStrict`), папки через `PathStrict`/`DirStrict`/`ListStrict`: «ключа/папки нет» = норма, прочитано = норма, любая ошибка доступа, перечисления или чтения = находка «проверить не удалось» = СТОП. Так же строго проверяются `PATH` (поиск `python3.14*.exe` по каждой существующей папке), папка `Python314` до и после установщика, списки «до/после» реестра и установленных программ, чистота папки проекта и `npm-cli.js` по prefix.
3. **Системный прокси проверяется по всем источникам.** `Internet Settings` пользователя, машины, 32-битной ветки и политик (`ProxyEnable`, `ProxyServer`, `AutoConfigURL`, `AutoDetect`); двоичные настройки подключений (`DefaultConnectionSettings`, `SavedLegacySettings`, VPN/модем: прокси, PAC, автообнаружение); прокси WinHTTP (`WinHttpSettings`); итоговый прокси .NET для pypi.org, files.pythonhosted.org, registry.npmjs.org, python.org (с учётом PAC и автообнаружения WPAD) и прокси по умолчанию окна. Что угодно включено = СТОП; прочитать не удалось = СТОП (в 7.1 ошибка чтения означала «прокси нет»). Автообнаружение WPAD включено в Windows по умолчанию, поэтому само по себе не СТОП: решает итог .NET.
4. Текст регулярного выражения разбора аргументов и `-like 'CommandNotFoundException*'` в файле 7.1 без обратных косых (сверено по байтам); обратные косые в присланном на аудит тексте появились при копировании (экранирование Markdown). Подробно в отчёте.

Что изменилось в редакции 7.1 против редакции 7 (self-audit проверки npm, 18.12):

1. **Окно PowerShell только без профиля: `powershell.exe -NoProfile`.** Найдено: в PowerShell псевдоним важнее функции и командлета. Псевдоним `Need` → `Out-Null` из профиля (или набранный в окне) отключил бы все проверки инструкции, псевдоним с именем полного пути к `node.exe` подменил бы запускаемую программу, функция `Get-Command` подменила бы поиск npm. Шаг 0 первым делом останавливается, если окно открыто без `-NoProfile` или установлен перехват поиска команд; затем `Assert-Commands` проверяет, что каждая команда, которой пользуются шаги 0–7, это функция этой инструкции или команда модуля из `$PSHOME`, а не псевдоним, функция окна или команда модуля из другой папки (в PowerShell 5.1 часть таких команд, например `Get-FileHash`, сама сделана функцией модуля). `Invoke-Checked` запускает найденное приложение как объект команды (`& $cmd`), а не по строке пути.
2. **Поиск по имени `npm` переписан (`Assert-NpmByName`).** Проверяются имя `npm`, `npm.ps1` и `npm` + каждое расширение из `PATHEXT` (как ищут PowerShell и cmd.exe), а также текущая папка. СТОП: псевдоним, функция, фильтр, командлет; любой найденный файл вне папки `node.exe`; файл в папке `node.exe`, которого нет в официальном Node 24.18.1 (допустимы только `npm`, `npm.cmd`, `npm.ps1`, каждый со своим SHA-256); ссылка; не нашлись `npm.cmd` и `npm.ps1` из папки `node.exe`; любая ошибка `Get-Command`, кроме «команда не найдена». Вызывается в шаге 0 и ещё раз в шаге 7.
3. **`Assert-NodeNpm` стоит непосредственно перед каждым запуском npm.** Все запуски npm идут только через `NpmRun`, `NpmOut`, `NpmOne`, `NpmPrefix`: каждая сначала проверяет команды окна, SHA-256 `node.exe` и отпечаток всех файлов npm, затем запускает `$NODEEXE $NPMCLI` (или `npm-prefix.js`). В редакции 7 проверка шла один раз в начале шага, а в шаге 6 за ней шло 11 запусков npm.

Что изменилось в редакции 7 против редакции 6 (по дополнительному аудиту 18.12):

1. **npm запускается без `npm.cmd`: `node.exe` + `npm-cli.js` из проверенной папки.** Найдено при аудите: `npm.cmd` (и `npm.ps1`) сам выбирает, какой npm запустить. Он вызывает `npm-prefix.js`, тот читает `%USERPROFILE%\.npmrc`, глобальный npmrc и `npm_config_prefix`, и если в `<prefix>\node_modules\npm\bin\npm-cli.js` лежит другой npm, `npm.cmd` запускает ЕГО. Редакция 6 сверяла отпечаток встроенного npm, а запускала `npm.cmd`, то есть могла запустить непроверенный npm (на Windows VM это воспроизведено, см. отчёт). Теперь каждый вызов npm = `$NODEEXE $NPMCLI …`, где оба пути найдены в шаге 0, `node.exe` сверен по SHA-256, `npm-cli.js` входит в отпечаток `npm-self`.
2. **`npm.cmd` и `npm.ps1` сверяются по SHA-256** с файлами официального Node 24.18.1 (они не запускаются, но ими пользуешься ты). Проверяется не только файл рядом с `node.exe`: всё, что PowerShell найдёт по имени `npm` (PATH, псевдонимы, функции профиля), обязано быть из папки `node.exe`. Если `npm.cmd` на этом ПК выбрал бы другой `npm-cli.js` (по настройкам пользователя или переменной `npm_config_prefix` любого уровня), СТОП.
3. **Проверенный файл = запускаемый файл.** SHA-256 `node.exe` и отпечаток npm проверяются заново прямо перед каждым шагом, где запускается npm (шаги 1, 3, 6, 7), а не один раз в начале.
4. `verify_locks.py` редакции 7: строгий разбор продолжения строк в `requirements-py314.lock`; в деревьях npm и снимках открываются только обычные файлы (FIFO, устройство, сокет, ссылка = СТОП без открытия, ошибка чтения = СТОП с текстом); сверка venv не выходит за пределы `.venv` и не проходит ссылки/junction; обязательная npm-зависимость, которой нет в `package-lock.json`, = СТОП; исключение снимка не может быть ссылкой или junction; любая непредусмотренная ошибка (нет файла, битый JSON, уже существующий файл снимка и т.п.) = СТОП с понятным текстом вместо traceback.
5. `Assert-Signed` возвращает ровно одну строку (SHA-256). Найдено на Windows VM: в редакции 6 строка лога тоже попадала в результат функции, сравнения вида `$nodeh -eq '…'` срабатывали только за счёт фильтрации массива; при новой повторной сверке это дало ложную остановку. Теперь сравнение строгое, со строкой.

Что было исправлено в редакции 6 против редакции 5 (по независимому аудиту 18.12):

1. **pip изолирован полностью.** Все унаследованные `PIP_*` убираются из окна (в шаге 0 и снова в начале каждого шага 1–7), каждый вызов pip идёт с `--isolated --require-virtualenv`, а `PIP_CONFIG_FILE=nul`. Ошибка редакции 5: там стояло `NUL`; pip отключает файлы настроек только при точном совпадении с `nul`, поэтому глобальный `ProgramData\pip\pip.ini` и `pip.ini` внутри venv всё равно читались. Перед установкой `pip config list` обязан быть пустым.
2. **npm изолирован полностью.** Все `npm_config_*` (любой регистр) убираются; пользовательский и глобальный файлы настроек заменяются своими пустыми (`--userconfig`, `--globalconfig`); файл проекта `.npmrc` с фиксированным текстом (`strict-ssl=true`, `ignore-scripts=true`, `registry`, `allow-git=none` и др.). Новая проверка `verify_locks.py npm-config` останавливает установку, если npm берёт хоть одну настройку из неподконтрольного источника или любое из 36 критичных значений не то; `strict-ssl`, `ignore-scripts`, `registry`, `allow-git` ещё раз читаются прямо у npm.
3. **Перед установщиком Python ищутся следы 3.14 восемью способами** (PEP 514 любого поставщика, «Программы и компоненты», Windows Installer API, реестр Windows Installer, Package Cache, папки по умолчанию, Microsoft Store, `py -0p` и PATH). Любая находка или невозможность проверить = СТОП. Ничего не удаляется.
4. **Программы запускаются по проверенному полному пути.** `py.exe`, Python 3.12.10, `node.exe`, `npm.cmd` (в редакции 7 npm идёт через `node.exe` + `npm-cli.js`) находятся один раз в шаге 0, у каждого проверяется подпись; у `node.exe` ещё и SHA-256 официального Node 24.18.1, у npm отпечаток всех 1916 файлов (новая команда `npm-self`), у установленного `python.exe` SHA-256. Прокси, свои корневые сертификаты, `NODE_OPTIONS` и подобные переменные = СТОП.
5. **Списки установленных программ** (записи «Программы и компоненты» и MSI) сравниваются до и после: разрешено добавить только Python 3.14.11.
6. **Каждая остановка записывается в лог.** В начале каждого блока стоит `trap`: причина СТОП (или любая ошибка PowerShell) попадает в `install_log_*.txt`, а не только на экран; шаг 0 создаёт лог первой строкой. Найденные при проверке на Windows ошибки редакции 5 (чтение `PIP_CONFIG_FILE=NUL`, журналы npm в `%LOCALAPPDATA%\npm-cache`, проверка `NODE_OPTIONS` после первого запуска node) исправлены.
7. Исправлены формулировки: шаг 1 проверяет 4 файла (не 5); что даёт и чего не даёт `--ignore-scripts`; таблица «какой хеш кто проверяет».

Из редакции 5 сохраняется (проверено на настоящей Windows): `verify_locks.py` пишет UTF-8 при английской локали, лог всегда UTF-8, при уже установленном Python 3.14 установщик 3.14.11 его удаляет, поэтому шаг 4 останавливается заранее. Файлы из этой папки нельзя пропускать через инструменты, меняющие концы строк (например Git с `autocrlf`): изменится SHA-256, и шаг 1 честно остановится.

## Главное правило: остановка

Любой из этих случаев означает **СТОП**. Дальше не идём, lock-файлы не правим, другую версию не подбираем, ничего не «чиним» автоматически. Присылаешь мне лог, решение за тобой.

1. Не совпал хоть один SHA-256: файла из этой папки, установщика Python, любого пакета (pip `--require-hashes`, npm `integrity`, RECORD внутри venv).
2. Версия не та: Python, Node, платформа, любой установленный пакет отличается от lock-файла.
3. Не хватает зависимости или есть лишняя: отчёт сухого прогона pip, `pip check`, сверка venv, сверка `node_modules`.
4. Неподходящее колесо (не `cp314`/`py3` под `win_amd64`), неизвестный домен, Git, локальный путь или прямая ссылка в lock-файлах или логах.
5. Любая программа вернула ненулевой код или упала.
6. Снимок «после» отличается от снимка «до», кроме ожидаемого: ветки реестра `HKCU\Software\Python\PythonCore\3.14`, строки `3.14` в `py -0p` и записей «Python 3.14.11 …» в списке установленных программ.
7. Найден любой след Python 3.14 (до запуска установщика) или проверить это не удалось (нет доступа к ключу реестра или папке, ключ удалён во время чтения, ошибка перечисления или чтения, любой код ошибки реестра, кроме «ключа нет»).
8. Настройки pip или npm берутся из неподконтрольного источника (переменная окружения, пользовательский или глобальный файл, лишняя строка во встроенном файле npm) или критичное значение не то (`strict-ssl`, `registry`, `ignore-scripts` и др.); `pip config list` не пуст.
9. Заданы переменные, меняющие загрузку: `HTTP(S)_PROXY`, `ALL_PROXY`, `NO_PROXY`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE/DIR`, `NODE_OPTIONS`, `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_EXTRA_CA_CERTS` и т.п.; включён системный прокси Windows в любом источнике (пользователь, машина, политики, PAC, WinHTTP, WinHTTP Advanced Proxy для user и machine, итоговый прокси .NET) или его не удалось проверить.
10. Подпись или SHA-256 у `py.exe`, Python 3.12.10, `node.exe`, `python.exe` 3.14.11, отпечаток файлов npm не те; SHA-256 `npm.cmd`/`npm.ps1` не как в официальном Node 24.18.1; по имени `npm` нашлось что-то не из папки `node.exe` или не официальный файл, или поиск не удался; `npm.cmd` на этом ПК запустил бы другой `npm-cli.js`.
11. Окно PowerShell открыто без `-NoProfile`, установлен перехват поиска команд, или команда инструкции перекрыта псевдонимом, функцией окна или командой модуля не из `$PSHOME`.

Как это сделано: каждый шаг это один блок `& { ... }`. Внешние программы запускаются только через `Invoke-Checked` (и короткие `Run`, `RunOut`, `RunOne` поверх неё). Она находит программу как приложение (`Get-Command -CommandType Application`) и запускает именно найденный объект (`& $cmd`), перед запуском ставит `$LASTEXITCODE` в заведомо невозможное значение, после запуска бросает исключение, если код не 0 или программа кода не вернула. `Need` бросает исключение при ложном условии. npm запускается только через `NpmRun`, `NpmOut`, `NpmOne`, `NpmPrefix`: каждая сначала вызывает `Assert-NodeNpm`. Окно открывается с `-NoProfile`, а `Assert-Commands` (конец шага 0 и перед каждым npm) проверяет, что ни `Need`, ни `Run`, ни одна другая команда инструкции не перекрыта псевдонимом или чужой функцией. Исключение обрывает весь блок, строка `ШАГ N: OK` печатается только последней строкой блока. **Следующий блок вставлять только после строки `ШАГ N: OK` от предыдущего.**

Что проверяется перед установщиком Python и чего проверка НЕ гарантирует. `Find-Python314` (шаг 0) ищет: ветки PEP 514 с тегом 3.14* у любого поставщика в HKCU/HKLM/WOW6432Node; записи «Программы и компоненты» `Python 3.14*` в трёх ветках; продукты Windows Installer `Python 3.14*` через официальный COM-интерфейс (продукты машины и текущего пользователя; `Win32_Product` не используется, он запускает проверку MSI); то же по реестру Windows Installer; папки кеша установщиков `Package Cache` с `python-3.14*.exe` или MSI Python версии 3.14; папки по умолчанию (`%LOCALAPPDATA%\Programs\Python\Python314*`, `Program Files`, `C:\Python314*`, менеджер установки Python); пакеты Microsoft Store `PythonSoftwareFoundation.Python.3.14`; строки `-V:3.14` в `py -0p` и `python3.14*.exe` в PATH. Каждый источник читается строго (редакция 7.2): нет ключа или папки = норма, ошибка доступа, перечисления или чтения = находка «проверить не удалось» = СТОП. Ограничения: не находятся файлы Python, скопированные в нестандартную папку без какой-либо регистрации (проверено на VM: такие файлы не мешают установщику); не видны установки «только для себя» других пользователей Windows; Python внутри других программ (Anaconda, Visual Studio, IDE) находится, только если он зарегистрирован по PEP 514. Утверждать, что найдены абсолютно все остатки, нельзя; при любом сомнении шаг 4 останавливается.

Если случилась остановка: ничего не удалять за пределами `D:\crypto_platform`, ничего не переустанавливать, прислать `install_log_*.txt` и все `*.log`, `*.json`, `*.txt` из `D:\crypto_platform`.

## Файлы

Новая пустая папка `D:\crypto_platform` (или клон приватного репозитория, по решению №4). В неё копируются из `phase1-locks` только эти файлы, без правки и без открытия в редакторе:

| Файл | Зачем | SHA-256 |
|---|---|---|
| `requirements-py314.lock` | 34 Python-пакета для CPython 3.14.11, Windows x64 | `8e7591de58fddce4c584f12e2079b750d74be3677f8c62e1f9fdea4c427271de` |
| `package.json` | npm-зависимости (точные версии) | `1cfb1fa8b3897affc112d60a90589b9be269d77c690a4f688ce6da15b0ed9ab2` |
| `package-lock.json` | полное npm-дерево, 120 записей | `b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d` |
| `verify_locks.py` | проверки (stdlib, только чтение и один новый файл снимка) | `f9d0e4b913a0d36f0aa150fd95464703186558ff738132cf553ca7ad716fbb2a` |

`requirements.lock` (3.12.10) и `archive_v1_NOT_USED` не копировать.

Происхождение хешей четырёх файлов: их посчитал я (`sha256sum`) в облачной песочнице над файлами, которые проверял; третья сторона их не подписывала. Они доказывают только, что у тебя те же файлы. Подлинность содержимого lock-файлов проверяется независимо в шаге 2: каждый из 34 SHA-256 сверяется с PyPI, каждый из 114 `integrity` с npm registry. Хеши опубликованы ещё в `README.md` и `review_rev6_2026-12-18.md`; при расхождении где угодно СТОП.

### Какой хеш кто проверяет

| Что | Значение | Кто проверяет | Откуда взято |
|---|---|---|---|
| 4 файла из таблицы выше | см. таблицу | инструкция, шаг 1 | посчитано мной в песочнице |
| 34 Python-пакета | SHA-256 в `requirements-py314.lock` | pip (`--require-hashes`) в шаге 5 + сверка с PyPI в шаге 2 + RECORD в venv | PyPI |
| 114 npm-архивов | sha512 `integrity` в `package-lock.json` | npm ci в шаге 6 + сверка с registry в шаге 2 | npm registry |
| Установщик Python 3.14.11 | `6151191b…dabae` + подпись PSF | инструкция, шаг 4 | python.org (ты подтвердил независимо) |
| `python.exe` 3.14.11 после установки | `fc50e7da042c5afdf66de615ddeb8aeea12bbfe098edd81b82340dbd9d8d0da6` + подпись PSF | инструкция, шаг 4 | **только из прогонов на Windows VM** (тот же установщик); третьей стороной не публикуется |
| `node.exe` 24.18.1 | `ac51903c4c111815d52280b1fdcc8da067cbb37e2fe1a765097b85c3292c8582` + подпись OpenJS | инструкция, шаг 0 и повторно в шагах 1, 3, 6, 7 | из официальных `node-v24.18.1-win-x64.zip` и `node-v24.18.1-x64.msi`; их SHA-256 сверены с `SHASUMS256.txt` с подписью ключа выпуска Node.js `DD792F5973C6DE52C432CBDAC77ABFA00DDBF2B7` |
| файлы npm 11.16.0 в Node | отпечаток `26d423cd…d9188` (1916 файлов, включая `bin\npm-cli.js`, который запускается) | инструкция, шаги 1, 3, 6, 7 (`npm-self`) | из тех же zip и MSI (совпадают); отличие от `npm-11.16.0.tgz` разобрано пофайлово в отчёте |
| `npm.cmd`, `npm.ps1` рядом с `node.exe` | `21b46c69ad6e2f231f02a9e120f4ba6c8e75fef5a45637103002eab99f888ab8`, `e8aedc8c76d6cb9423b70ede071228f7cb1644094c114b8721ae6d121100d4fe` | инструкция, шаг 0 (не запускаются) | из официального `node-v24.18.1-win-x64.zip` (SHA-256 архива сверен с подписанным `SHASUMS256.txt`); из MSI: см. отчёт редакции 7 |
| `npm` (без расширения) рядом с `node.exe`, если есть | `13372aa943f8eb32c9a8b6f946ed6a49118edd60051321953288b1f35611aefb` | инструкция, шаги 0 и 7, `Assert-NpmByName` (не запускается) | из того же официального zip |
| `py.exe`, Python 3.12.10 | только подпись PSF (хеш пишется в лог) | инструкция, шаг 0 | уже стоят на ПК |
| Состав `node_modules`, RECORD в venv, снимки, реестр | — | инструкция, шаги 5–7 | вычисляется на месте |
| Всё остальное в отчёте (тесты, сценарии) | — | **только CI** (одноразовая VM), не инструкция | — |

Установщик Python: `https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe`, официальный SHA-256 `6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae` (ты подтвердил его независимо), подпись Authenticode «Python Software Foundation».

Node.js (если ещё не стоит; это отдельный пункт списка установок и отдельное «да»): официальный `node-v24.18.1-x64.msi` с nodejs.org, SHA-256 `af4a0651a26f04ac240f00fec872f305547ca2aa56301c41dfd63a29eb2ab836`. Инструкция проверяет уже установленный Node и не ставит его.

---

## Шаг 0. Сессия PowerShell и функции

Новое окно Windows PowerShell **без профиля**, не от администратора: Win+R → `powershell.exe -NoProfile` → Enter. Без `-NoProfile` шаг 0 остановится первым же действием, ещё до любой команды PowerShell: профиль может задать псевдонимы и функции, которые важнее команд инструкции.

```powershell
& {
  # ---- rev7.2: проверка окна ПЕРВОЙ, до любой команды PowerShell. Профиль мог подменить любую команду
  # (Set-Location, Get-Date, LogW, Write-Host...), поэтому до конца этой проверки здесь только операторы
  # языка и методы .NET: ни одного командлета, функции или псевдонима. Без -NoProfile блок сразу остановится.
  $stop72 = $null
  try {
    # Разбор командной строки powershell.exe так же, как её разбирает Windows PowerShell 5.1: параметры
    # идут до первого слова-не-параметра или до -Command/-File/-EncodedCommand; всё дальше = текст команды
    # или аргументы скрипта, там слово -NoProfile ничего не значит. Сокращения параметров допускаются, как
    # у powershell.exe; неоднозначное или неизвестное слово = конец разбора (то есть -NoProfile после него
    # не засчитывается: лучше лишняя остановка, чем ложный «без профиля»).
    $cl = [System.Environment]::GetCommandLineArgs(); $noProfile = $false
    for ($k = 1; $k -lt $cl.Length; $k++) {
      $a = [string]$cl[$k]
      if ($a.Length -lt 2 -or ($a[0] -ne '-' -and $a[0] -ne '/')) { break }   # начало текста команды
      $p = $a.Substring(1).ToLowerInvariant(); $long = $null
      foreach ($n in 'noprofile', 'nologo', 'noexit', 'noninteractive', 'sta', 'mta', 'command', 'file', 'encodedcommand',
                     'executionpolicy', 'windowstyle', 'version', 'inputformat', 'outputformat', 'psconsolefile', 'configurationname') {
        if ($n.StartsWith($p)) { if ($null -eq $long) { $long = $n } else { $long = '?' } }
      }
      if ($p -eq 'ep') { $long = 'executionpolicy' }
      if ($long -eq 'noprofile') { $noProfile = $true }
      elseif ($long -eq 'nologo' -or $long -eq 'noexit' -or $long -eq 'noninteractive' -or $long -eq 'sta' -or $long -eq 'mta') { }
      elseif ($long -eq 'executionpolicy' -or $long -eq 'windowstyle' -or $long -eq 'version' -or $long -eq 'inputformat' -or
              $long -eq 'outputformat' -or $long -eq 'psconsolefile' -or $long -eq 'configurationname') { $k++ }   # параметр со значением
      else { break }   # -Command, -File, -EncodedCommand, неоднозначное или неизвестное
    }
    if (-not $noProfile) { $stop72 = "СТОП: окно PowerShell открыто без -NoProfile ($($cl -join ' ')). Закрой его и открой: Win+R -> powershell.exe -NoProfile" }
    else {
      # Перехваты поиска команд (их мог поставить кто угодно, набрав команду в этом окне)
      $ic = $ExecutionContext.InvokeCommand
      foreach ($hk in 'PreCommandLookupAction', 'PostCommandLookupAction', 'CommandNotFoundAction') {
        if ($null -ne $ic.$hk) { $stop72 = "СТОП: в окне установлен перехват поиска команд ($hk)"; break }
      }
    }
  } catch { $stop72 = 'СТОП: проверить окно PowerShell не удалось: ' + $_.Exception.Message }
  if ($null -ne $stop72) {
    # rev7.3: причина остановки пишется в КОРЕНЬ D:\crypto_platform (подкаталогов нет). Если папки ещё нет, её создаёт
    # .NET. Не удалось записать = причина ошибки записи добавляется к тексту остановки и показывается на экране:
    # ошибка журнала не скрывается. На экран через [Console] (.NET), а не командами PowerShell: их мог подменить профиль.
    $f72 = 'D:\crypto_platform\install_log_' + [System.DateTime]::Now.ToString('yyyy-MM-dd_HHmmss') + '_STOP.txt'
    try {
      $null = [System.IO.Directory]::CreateDirectory('D:\crypto_platform')
      [System.IO.File]::AppendAllText($f72, $stop72 + "`r`n", [System.Text.UTF8Encoding]::new($false))
      $stop72 = $stop72 + ' [записано в ' + $f72 + ']'
    } catch {
      $stop72 = $stop72 + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $f72 + ': ' + $_.Exception.Message + ']'
    }
    [System.Console]::WriteLine($stop72)
    throw $stop72
  }
  # Проверка окна пройдена. Дальше шаг 0 как раньше (вложенный блок, отступ тела сохранён).
  & {
  $global:ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { try { LogW ('СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', '')) } catch {}; break }
  $global:ProgressPreference = 'SilentlyContinue'
  Set-Location -LiteralPath 'D:\crypto_platform'
  $global:LOG = "D:\crypto_platform\install_log_$(Get-Date -Format yyyy-MM-dd_HHmmss).txt"
  # Вывод программ читаем как UTF-8 (только это окно PowerShell; системные настройки не меняются).
  # Без этого Windows PowerShell 5.1 искажает не-ASCII вывод программ.
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
  # Строка на экран и в лог, лог всегда UTF-8 (Tee-Object в 5.1 пишет UTF-16 и портит лог)
  # Все строки лога пишутся одним способом (.NET): UTF-8 без BOM, концы строк CRLF.
  $global:UTF8NB = New-Object System.Text.UTF8Encoding $false
  function global:LogW([string[]]$lines) { [IO.File]::AppendAllText($global:LOG, (($lines -join "`r`n") + "`r`n"), $global:UTF8NB) }
  function global:Log { process { Write-Output "$_"; LogW "$_" } }
  LogW "ШАГ 0: начало $(Get-Date -Format s); PowerShell $($PSVersionTable.PSVersion); пользователь $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
  # (rev7.2: проверка -NoProfile и перехватов поиска команд перенесена в самое начало блока, до Set-Location/Get-Date/LogW)

  function global:Invoke-Checked {
    # Запуск внешней программы. Пишет stdout+stderr в лог. Исключение, если код выхода не 0
    # или программа кода не вернула. Возвращает строки stdout.
    param([Parameter(Mandatory = $true)][string]$Exe, [string[]]$ArgList = @(), [switch]$Quiet)
    $cmd = Get-Command -Name $Exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
    LogW "> $($cmd.Source) $($ArgList -join ' ')"
    $global:LASTEXITCODE = -424242
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    # запускается найденный объект приложения, не строка пути (строку мог бы перехватить псевдоним с таким именем)
    try { $all = @(& $cmd @ArgList 2>&1) } finally { $ErrorActionPreference = $old }
    $code = $global:LASTEXITCODE
    $out = @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    $err = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    if ($out.Count + $err.Count -gt 0) { LogW ($out + $err) }
    if (-not $Quiet) { ($out + $err) | ForEach-Object { Write-Host $_ } }
    if ($code -eq -424242) { throw "СТОП: $Exe не вернул код завершения" }
    if ($code -ne 0) { throw "СТОП: $Exe $($ArgList -join ' ') -> код $code" }
    return $out
  }
  function global:Run    { $null = Invoke-Checked -Exe $args[0] -ArgList @($args | Select-Object -Skip 1) }
  function global:RunOut { Invoke-Checked -Exe $args[0] -ArgList @($args | Select-Object -Skip 1) -Quiet }
  function global:RunOne {
    $r = @(Invoke-Checked -Exe $args[0] -ArgList @($args | Select-Object -Skip 1) -Quiet | Where-Object { "$_".Trim() -ne '' })
    if ($r.Count -lt 1) { throw "СТОП: $($args[0]) ничего не вывел" }
    return "$($r[-1])".Trim()
  }
  function global:Need($cond, $msg) { if (-not $cond) { throw "СТОП: $msg" } }
  function global:Ok($n) { "ШАГ ${n}: OK" | Log }
  function global:RegState {
    # PATH и связанные переменные пользователя/машины + ветки реестра Python и ассоциаций .py
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($scope in 'User', 'Machine') {
      foreach ($v in 'Path', 'PATHEXT', 'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'PIP_CONFIG_FILE', 'NODE_OPTIONS', 'NODE_PATH') {
        $lines.Add("ENV $scope $v = " + (EnvRegStrict $v $scope))   # rev7.3: строго, без раскрытия %VAR%
      }
    }
    $roots = @('HKCU:\Software\Python', 'HKLM:\SOFTWARE\Python', 'HKLM:\SOFTWARE\WOW6432Node\Python')
    foreach ($h in 'HKCU:\Software\Classes', 'HKLM:\SOFTWARE\Classes') {
      foreach ($c in '.py', '.pyw', '.pyz', '.pyzw', '.pyc', 'Python.File', 'Python.NoConFile', 'Python.ArchiveFile', 'Python.NoConArchiveFile', 'Python.CompiledFile') { $roots += "$h\$c" }
    }
    foreach ($h in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths') {
      foreach ($c in 'python.exe', 'pythonw.exe', 'py.exe', 'node.exe') { $roots += "$h\$c" }
    }
    foreach ($root in $roots) {
      $t = RegTreeStrict $root      # rev7.3: вся ветка через Win32 API; нет ключа = MISSING, любая ошибка = СТОП
      if ($null -eq $t) { $lines.Add("KEY $root MISSING"); continue }
      foreach ($l in $t) { $lines.Add($l) }
    }
    return ,@($lines | Sort-Object)
  }
  function global:Compare-Lines($before, $after, $allowAdded, $allowRemoved, $what) {
    # Разрешены только изменения, подходящие под регулярные выражения $allowAdded / $allowRemoved
    # ($null = никаких). Всё остальное = СТОП.
    $before = @($before); $after = @($after)
    $removed = @($before | Where-Object { $after -notcontains $_ })
    $added = @($after | Where-Object { $before -notcontains $_ })
    foreach ($l in $removed) { "  удалено: $l" | Log }
    foreach ($l in $added) { "  добавлено: $l" | Log }
    $badA = @($added | Where-Object { -not $allowAdded -or $_ -notmatch $allowAdded })
    $badR = @($removed | Where-Object { -not $allowRemoved -or $_ -notmatch $allowRemoved })
    Need ($badA.Count -eq 0 -and $badR.Count -eq 0) "$what изменилось (см. строки выше)"
  }

  function global:ProductList {
    # Установленные программы: видимые записи «Программы и компоненты» + зарегистрированные MSI-продукты
    $lines = New-Object System.Collections.Generic.List[string]
    # rev7.2: строгое чтение (ветки нет = пусто; нет доступа = СТОП, а не пустой список)
    foreach ($u in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
      $es = RegSubKeysStrict $u 'DisplayName', 'DisplayVersion'
      if ($null -ne $es) { foreach ($e in $es) { if ($e.DisplayName) { $lines.Add("UNINSTALL $($e.DisplayName) | $($e.DisplayVersion)") } } }
    }
    foreach ($pr in 'HKLM:\SOFTWARE\Classes\Installer\Products', 'HKCU:\Software\Microsoft\Installer\Products') {
      $es = RegSubKeysStrict $pr 'ProductName'
      if ($null -ne $es) { foreach ($e in $es) { if ($e.ProductName) { $lines.Add("MSI $($e.ProductName)") } } }
    }
    return ,@($lines | Sort-Object -Unique)
  }
  $global:PROD_ADD_OK = '^(UNINSTALL|MSI) Python 3\.14\.11 '

  function global:Clear-ToolEnv {
    # Все унаследованные переменные pip (PIP_*) и npm (npm_config_*, без учёта регистра) удаляются
    # из окружения ЭТОГО окна PowerShell (не из системы). Имена пишутся в лог, значения нет.
    foreach ($e in @(Get-ChildItem Env: | Where-Object { $_.Name -match '^(PIP_|NPM_CONFIG_)' })) {
      "  удалена переменная окна: $($e.Name)" | Log
      Remove-Item -LiteralPath "Env:$($e.Name)"
    }
    foreach ($n in 'NODE_ENV', 'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'PYTHONUSERBASE') {
      if (Test-Path -LiteralPath "Env:$n") { "  удалена переменная окна: $n" | Log; Remove-Item -LiteralPath "Env:$n" }
    }
    $left = @(Get-ChildItem Env: | Where-Object { $_.Name -match '^(PIP_|NPM_CONFIG_)' })
    Need ($left.Count -eq 0) "не удалось убрать переменные: $(@($left | ForEach-Object Name) -join ', ')"
  }
  function global:Assert-NetEnv {
    # Переменные, которые меняют, откуда и как идут загрузки (прокси, корневые сертификаты, код Node).
    # Их не убираем молча: их кто-то задал в системе или профиле, это нужно понять. СТОП.
    $bad = @(Get-ChildItem Env: | Where-Object { $_.Name -match '^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|SSL_CERT_FILE|SSL_CERT_DIR|PYTHONHTTPSVERIFY|NODE_OPTIONS|NODE_TLS_REJECT_UNAUTHORIZED|NODE_EXTRA_CA_CERTS|NODE_USE_SYSTEM_CA|NODE_PATH)$' } | ForEach-Object { $_.Name })
    Need ($bad.Count -eq 0) "заданы переменные окружения, влияющие на загрузку: $($bad -join ', ')"
    # Системный прокси Windows (rev7.2: все источники, пользователя и машины, включая политики). Его читают
    # Python/pip (ProxyEnable/ProxyServer пользователя), Invoke-WebRequest шага 4 (.NET: настройки WinINET,
    # файл PAC, автообнаружение WPAD, defaultProxy из .config) и службы на WinHTTP. Включён любой = СТОП.
    # Не удалось прочитать любой источник = СТОП, а не «прокси нет». Только чтение.
    $px = New-Object System.Collections.Generic.List[string]
    $wpad = New-Object System.Collections.Generic.List[string]
    $nRead = 0
    foreach ($r in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings',
                   'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') {
      $v = RegValuesStrict $r @('ProxyEnable', 'ProxyServer', 'AutoConfigURL', 'AutoDetect')
      if ($null -ne $v) {
        $nRead++
        foreach ($n in 'ProxyEnable', 'AutoDetect') {
          # включено = значение есть и не 0 (DWORD; если вдруг двоичное, хоть один ненулевой байт)
          $x = $v[$n]
          $on = if ($x -is [byte[]]) { @($x | Where-Object { $_ -ne 0 }).Count -gt 0 } else { "$x" -ne '' -and "$x" -ne '0' }
          if ($on -and $n -eq 'ProxyEnable') { $px.Add("$r ProxyEnable=$x ProxyServer=$($v['ProxyServer'])") }
          if ($on -and $n -eq 'AutoDetect') { $wpad.Add("$r AutoDetect=$x") }
        }
        if ("$($v['AutoConfigURL'])" -ne '') { $px.Add("$r AutoConfigURL=$($v['AutoConfigURL'])") }
      }
      # Настройки подключений: DefaultConnectionSettings, SavedLegacySettings, подключения VPN/модема (флаги в байте 8:
      # 0x02 прокси, 0x04 адрес PAC, 0x08 автообнаружение) и WinHttpSettings (байт 8: 1 = напрямую)
      $cv = RegValuesStrict "$r\Connections" @()
      if ($null -ne $cv) {
        $nRead++
        foreach ($n in @($cv.Keys)) {
          $b = $cv[$n]
          if ($b -isnot [byte[]] -or $b.Length -lt 12) { $px.Add("$r\Connections [$n]: формат не распознан (проверить нельзя)"); continue }
          if ($n -eq 'WinHttpSettings') { if ($b[8] -ne 1 -or $b[9] -ne 0 -or $b[10] -ne 0 -or $b[11] -ne 0) { $px.Add("WinHTTP: $r\Connections [WinHttpSettings] флаги $($b[8]) (1 = напрямую)") } ; continue }
          if ($b[8] -band 0x02) { $px.Add("$r\Connections [$n]: включён прокси-сервер") }
          if ($b[8] -band 0x04) { $px.Add("$r\Connections [$n]: включён адрес автонастройки (PAC)") }
          if ($b[8] -band 0x08) { $wpad.Add("$r\Connections [$n]") }
        }
      }
    }
    # rev7.3: те же настройки ещё двумя независимыми путями (на VM проверено, где их хранит netsh winhttp set advproxy:
    # setting-scope=user пишет ProxyEnable/ProxyServer/AutoConfigURL и блобы Connections в HKCU, setting-scope=machine
    # то же в HKLM и HKLM\WOW6432Node плюс политику ProxySettingsPerUser=0 в HKLM\SOFTWARE\Policies; всё это читается выше).
    # (а) API WinHTTP с кодом ошибки: настройки пользователя (их показывает advproxy) и прокси WinHTTP по умолчанию.
    try {
      $wu = [FiReg73]::WinHttpUser()
      if ($wu[2] -ne '') { $px.Add("WinHTTP API, настройки пользователя: прокси $($wu[2])") }
      if ($wu[1] -ne '') { $px.Add("WinHTTP API, настройки пользователя: адрес PAC $($wu[1])") }
      if ($wu[0] -eq '1') { $wpad.Add('WinHTTP API: автообнаружение') }
      $wd = [FiReg73]::WinHttpDefault()
      if ($wd[0] -ne '1') { $px.Add("WinHTTP API, прокси по умолчанию: тип доступа $($wd[0]) (1 = напрямую) $($wd[1])") }
    } catch { $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }; $px.Add("WinHTTP API: проверить не удалось: $($x.Message)") }
    # (б) netsh winhttp show advproxy (как советует Microsoft). Сам по себе он НЕ fail-closed: на VM, когда этому
    # пользователю закрыто чтение Internet Settings, netsh всё равно отвечает с кодом 0 и о проблеме не сообщает
    # (берёт данные не из того, что можем прочитать мы). Поэтому он только дополняет проверки выше: код не 0,
    # нет JSON или нет полей true/false = СТОП «проверить нельзя»; включённый прокси или PAC = СТОП.
    try {
      $ao = @(RunOut $NETSHEXE winhttp show advproxy) -join "`n"
      $i = $ao.IndexOf('{'); $j = $ao.LastIndexOf('}')
      if ($i -lt 0 -or $j -le $i) { throw "в выводе нет JSON: $ao" }
      $aj = $ao.Substring($i, $j - $i + 1) | ConvertFrom-Json
      foreach ($fl in 'ProxyIsEnabled', 'AutoConfigIsEnabled', 'AutoDetect', 'PerUserProxySettings') { if ($aj.$fl -isnot [bool]) { throw "в выводе нет поля $fl со значением true/false: $ao" } }
      if ($aj.ProxyIsEnabled) { $px.Add("advproxy ($(if ($aj.PerUserProxySettings) { 'пользователь' } else { 'машина' })): включён прокси $($aj.Proxy)") }
      if ($aj.AutoConfigIsEnabled) { $px.Add("advproxy ($(if ($aj.PerUserProxySettings) { 'пользователь' } else { 'машина' })): включён PAC $($aj.AutoconfigUrl)") }
      if ($aj.AutoDetect) { $wpad.Add('advproxy: автообнаружение') }
    } catch { $px.Add("netsh winhttp show advproxy: проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
    # Итог так, как его видит .NET (им пользуется Invoke-WebRequest шага 4): системный прокси с учётом PAC и
    # автообнаружения WPAD (оно включено в Windows по умолчанию, поэтому само по себе не СТОП) и прокси по
    # умолчанию этого окна (defaultProxy из powershell.exe.config/machine.config или заданный в сессии).
    try {
      $sp = [System.Net.WebRequest]::GetSystemWebProxy(); $dp = [System.Net.WebRequest]::DefaultWebProxy
      foreach ($u in 'https://pypi.org/simple/', 'https://files.pythonhosted.org/packages/', 'https://registry.npmjs.org/', 'https://www.python.org/ftp/python/') {
        $uri = [System.Uri]$u
        if (-not $sp.IsBypassed($uri) -or $sp.GetProxy($uri).AbsoluteUri -ne $uri.AbsoluteUri) { $px.Add("системный прокси для ${u}: $($sp.GetProxy($uri))") }
        if ($null -ne $dp -and (-not $dp.IsBypassed($uri) -or $dp.GetProxy($uri).AbsoluteUri -ne $uri.AbsoluteUri)) { $px.Add("прокси по умолчанию окна для ${u}: $($dp.GetProxy($uri))") }
      }
    } catch { $px.Add("итоговый прокси .NET проверить не удалось: $($_.Exception.Message)") }
    Need ($px.Count -eq 0) "включён системный прокси Windows или его нельзя проверить: $($px -join '; ')"
    # rev7.3: в лог и то, что ответили API WinHTTP и advproxy (доказательство, что источники прочитаны)
    "  прокси: прочитано ключей $nRead, прокси нет; WinHTTP API: автообнаружение пользователя $($wu[0]), прокси по умолчанию: тип доступа $($wd[0]); advproxy: ProxyIsEnabled $($aj.ProxyIsEnabled), AutoConfigIsEnabled $($aj.AutoConfigIsEnabled), AutoDetect $($aj.AutoDetect), PerUserProxySettings $($aj.PerUserProxySettings); автообнаружение WPAD: $(if ($wpad.Count) { 'включено (' + ($wpad -join '; ') + '; итог .NET: напрямую)' } else { 'выключено' })" | Log
  }
  function global:Assert-Signed($path, $subjectRe, $what) {
    $s = Get-AuthenticodeSignature -LiteralPath $path
    Need ($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match $subjectRe) "$what ${path}: подпись $($s.Status), $($s.SignerCertificate.Subject)"
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower()
    # строка только на экран и в лог (не в вывод функции): функция возвращает ровно одну строку, хеш
    $line = "  ${what}: $path | подпись Valid | $($s.SignerCertificate.Subject) | отпечаток $($s.SignerCertificate.Thumbprint) | SHA-256 $h"
    Write-Host $line; LogW $line
    return $h
  }
  # Все команды, которыми пользуются шаги 0–7 (полноту списка проверяет тест по разбору всех блоков)
  $global:OWNCMDS = @('LogW', 'Log', 'Invoke-Checked', 'Run', 'RunOut', 'RunOne', 'Need', 'Ok', 'RegState', 'Compare-Lines',
    'ProductList', 'Clear-ToolEnv', 'Assert-NetEnv', 'Assert-Signed', 'Assert-Commands', 'Assert-NodeNpm', 'Assert-NpmByName',
    'NpmRun', 'NpmOut', 'NpmOne', 'NpmPrefix', 'Find-Python314', 'RegSubKeysStrict', 'RegValuesStrict', 'PathStrict', 'DirStrict', 'ListStrict',
    'RegTreeStrict', 'EnvRegStrict')
  $global:PSCMDS = @('Add-Type', 'ConvertFrom-Json', 'ForEach-Object', 'Get-AppxPackage', 'Get-AuthenticodeSignature', 'Get-ChildItem', 'Get-Command', 'Get-Content',
    'Get-Date', 'Get-FileHash', 'Get-Item', 'Get-ItemProperty', 'Get-Location', 'Invoke-WebRequest', 'Join-Path', 'New-Object',
    'Remove-Item', 'Resolve-Path', 'Select-Object', 'Set-Content', 'Set-Location', 'Sort-Object', 'Split-Path', 'Start-Process',
    'Test-Path', 'Where-Object', 'Write-Host', 'Write-Output')
  function global:Assert-Commands {
    # Каждое имя должно найтись именно тем, что задумано: функции инструкции = функции окна (не псевдоним,
    # не функция модуля), команды PowerShell = команды модулей из $PSHOME (не псевдоним, не функция окна,
    # не команда модуля из другой папки).
    # Поиск через $ExecutionContext.InvokeCommand.GetCommand: тот же порядок, что при запуске, перекрыть его нельзя.
    $ic = $ExecutionContext.InvokeCommand
    foreach ($hk in 'PreCommandLookupAction', 'PostCommandLookupAction', 'CommandNotFoundAction') {
      if ($null -ne $ic.$hk) { throw "СТОП: в окне установлен перехват поиска команд ($hk)" }
    }
    $psh = [IO.Path]::GetFullPath($PSHOME).TrimEnd('\') + '\'
    foreach ($n in $OWNCMDS) {
      $c = $ic.GetCommand($n, [Management.Automation.CommandTypes]::All)
      if ($null -eq $c -or "$($c.CommandType)" -cne 'Function' -or $null -ne $c.Module) { throw "СТОП: команда инструкции $n перекрыта: $(if ($c) { "$($c.CommandType) $($c.Name) $($c.ModuleName)" } else { 'не найдена' })" }
    }
    foreach ($n in $PSCMDS) {
      $c = $ic.GetCommand($n, [Management.Automation.CommandTypes]::All)
      # В Windows PowerShell 5.1 часть команд модулей из $PSHOME сделана функциями (например, Get-FileHash),
      # поэтому допустим командлет или функцию, но только из модуля в $PSHOME (своя функция окна модуля не имеет)
      if ($null -eq $c -or "$($c.CommandType)" -cnotin 'Cmdlet', 'Function') { throw "СТОП: команда PowerShell $n перекрыта: $(if ($c) { "$($c.CommandType) $($c.Name)" } else { 'не найдена' })" }
      $core = [bool]($c.PSSnapIn -and $c.PSSnapIn.Name -ceq 'Microsoft.PowerShell.Core')
      $inHome = $false
      if (-not $core -and $null -ne $c.Module -and "$($c.Module.ModuleBase)" -ne '') {
        $inHome = ([IO.Path]::GetFullPath($c.Module.ModuleBase).TrimEnd('\') + '\').StartsWith($psh, [StringComparison]::OrdinalIgnoreCase)
      }
      if (-not ($core -or $inHome)) { throw "СТОП: команда PowerShell $n перекрыта: $($c.CommandType) не из модуля Windows PowerShell (модуль '$($c.ModuleName)' $(if ($c.Module) { $c.Module.ModuleBase }))" }
    }
  }
  function global:Assert-NodeNpm {
    # Прямо перед запуском npm: команды окна не перекрыты, node.exe тот же (SHA-256),
    # все файлы npm те же (npm-self, включая npm-cli.js)
    Assert-Commands
    $ni = Get-Item -LiteralPath $NODEEXE -Force -ErrorAction Stop
    Need (-not ($ni.Attributes -band [IO.FileAttributes]::ReparsePoint)) "$NODEEXE является ссылкой"
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $NODEEXE).Hash.ToLower()
    Need ($h -eq $NODESHA) "node.exe изменился с шага 0: SHA-256 $h"
    $ci = Get-Item -LiteralPath $NPMCLI -Force -ErrorAction Stop
    Need (-not ($ci.Attributes -band [IO.FileAttributes]::ReparsePoint)) "$NPMCLI является ссылкой"
    Run $CHKPY -I -B verify_locks.py npm-self $NPMDIR "--expect=$NPMSELF"
  }
  # Единственный способ запустить npm в этой инструкции: проверка прямо перед КАЖДЫМ запуском,
  # затем проверенный node.exe с проверенным npm-cli.js (npm-prefix.js), без npm.cmd/npm.ps1
  function global:NpmRun    { Assert-NodeNpm; Run $NODEEXE $NPMCLI @args }
  function global:NpmOut    { Assert-NodeNpm; RunOut $NODEEXE $NPMCLI @args }
  function global:NpmOne    { Assert-NodeNpm; RunOne $NODEEXE $NPMCLI @args }
  function global:NpmPrefix { Assert-NodeNpm; RunOne $NODEEXE $NPMPFX }
  # ---- rev7.2: строгое чтение реестра и папок (только чтение). Три исхода и только три:
  # «нет такого ключа/папки» = норма; прочитано без ошибок = норма; ЛЮБАЯ ошибка доступа, перечисления
  # или чтения = исключение «СТОП: ...». Ни -ErrorAction SilentlyContinue, ни Test-Path (он отвечает
  # «нет» и тогда, когда прочитать не дали).
  # ---- rev7.3: реестр читается ТОЛЬКО через Win32 API (RegOpenKeyEx, RegEnumKeyEx, RegEnumValue, RegQueryValueEx)
  # с проверкой кода КАЖДОЙ операции. .NET (RegistryKey.OpenSubKey/GetValue) не используется: на VM проверено, что
  # OpenSubKey на ошибке 1018 (ключ удалён) возвращает $null, как будто ключа нет, а GetValue на любой ошибке молча
  # возвращает «значения нет». «Ключа нет» = только коды 2 и 3; «значения нет» = только код 2; конец списка = только
  # код 259; всё остальное (5, 1018, 1009/1015/1016, 87, неизвестные коды) = СТОП с номером кода.
  # Тот же класс читает настройки прокси WinHTTP через API (для Assert-NetEnv). Компилирует его сам Windows
  # PowerShell (Add-Type, без загрузок); если такой тип в окне уже есть с другим текстом, Add-Type остановится ошибкой.
  Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public class FiRegError : Exception {
  public readonly int Code;
  public FiRegError(int code, string message) : base(message) { Code = code; }
}
public static class FiReg73 {
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegOpenKeyExW(IntPtr hKey, string subKey, int options, int sam, out IntPtr result);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr hKey);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegEnumKeyExW(IntPtr hKey, int index, StringBuilder name, ref int nameLen, IntPtr reserved, IntPtr cls, IntPtr clsLen, IntPtr lastWrite);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegEnumValueW(IntPtr hKey, int index, StringBuilder name, ref int nameLen, IntPtr reserved, IntPtr type, IntPtr data, IntPtr dataLen);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegQueryValueExW(IntPtr hKey, string name, IntPtr reserved, out int type, byte[] data, ref int dataLen);
  [StructLayout(LayoutKind.Sequential)] struct WINHTTP_PROXY_INFO { public int dwAccessType; public IntPtr lpszProxy; public IntPtr lpszProxyBypass; }
  [StructLayout(LayoutKind.Sequential)] struct WINHTTP_CURRENT_USER_IE_PROXY_CONFIG { public bool fAutoDetect; public IntPtr lpszAutoConfigUrl; public IntPtr lpszProxy; public IntPtr lpszProxyBypass; }
  [DllImport("winhttp.dll", SetLastError = true)] static extern bool WinHttpGetDefaultProxyConfiguration(ref WINHTTP_PROXY_INFO info);
  [DllImport("winhttp.dll", SetLastError = true)] static extern bool WinHttpGetIEProxyConfigForCurrentUser(ref WINHTTP_CURRENT_USER_IE_PROXY_CONFIG config);
  [DllImport("kernel32.dll")] static extern IntPtr GlobalFree(IntPtr mem);
  const int KEY_READ = 0x20019, KEY_WOW64_64KEY = 0x0100;
  const int ERROR_FILE_NOT_FOUND = 2, ERROR_PATH_NOT_FOUND = 3, ERROR_MORE_DATA = 234, ERROR_NO_MORE_ITEMS = 259;
  static string Text(int code) { return new System.ComponentModel.Win32Exception(code).Message; }
  static FiRegError Err(string what, string where, int code) { return new FiRegError(code, what + " " + where + ": код " + code + " (" + Text(code) + ")"); }
  static IntPtr Root(string root) {
    if (root == "HKCU") return new IntPtr(unchecked((int)0x80000001));
    if (root == "HKLM") return new IntPtr(unchecked((int)0x80000002));
    throw new FiRegError(-1, "неизвестный раздел реестра " + root);
  }
  // Открыть ключ. IntPtr.Zero = ключа нет: ТОЛЬКО коды 2 (ERROR_FILE_NOT_FOUND) и 3 (ERROR_PATH_NOT_FOUND).
  // Любой другой код (5 нет доступа, 1018 ключ удалён, 1009/1015/1016 ошибки реестра, 87, неизвестный) = исключение.
  public static IntPtr Open(string root, string sub) {
    IntPtr h; int c = RegOpenKeyExW(Root(root), sub, 0, KEY_READ | KEY_WOW64_64KEY, out h);
    if (c == 0) return h;
    if (c == ERROR_FILE_NOT_FOUND || c == ERROR_PATH_NOT_FOUND) return IntPtr.Zero;
    throw Err("открытие ключа", root + "\\" + sub, c);
  }
  // Открыть подключ, который только что вернуло перечисление: любой код, кроме 0, = исключение (и «исчез во время чтения»).
  public static IntPtr OpenChild(IntPtr parent, string name, string where) {
    IntPtr h; int c = RegOpenKeyExW(parent, name, 0, KEY_READ | KEY_WOW64_64KEY, out h);
    if (c == 0) return h;
    throw Err("открытие подключа", where + "\\" + name, c);
  }
  public static void Close(IntPtr h) { if (h != IntPtr.Zero) RegCloseKey(h); }
  // Имена подключей: конец списка только по коду 259; любой другой код = исключение.
  public static string[] SubKeyNames(IntPtr h, string where) {
    List<string> r = new List<string>();
    for (int i = 0; ; i++) {
      StringBuilder sb = new StringBuilder(260); int n = 260;
      int c = RegEnumKeyExW(h, i, sb, ref n, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
      if (c == ERROR_NO_MORE_ITEMS) break;
      if (c != 0) throw Err("перечисление подключей", where, c);
      r.Add(sb.ToString(0, n));
    }
    return r.ToArray();
  }
  // Имена значений: так же строго.
  public static string[] ValueNames(IntPtr h, string where) {
    List<string> r = new List<string>();
    for (int i = 0; ; i++) {
      StringBuilder sb = new StringBuilder(16384); int n = 16384;
      int c = RegEnumValueW(h, i, sb, ref n, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
      if (c == ERROR_NO_MORE_ITEMS) break;
      if (c != 0) throw Err("перечисление значений", where, c);
      r.Add(sb.ToString(0, n));
    }
    return r.ToArray();
  }
  // Значение: null = значения нет (ТОЛЬКО код 2); любой другой код = исключение. Строки без раскрытия %VAR%.
  public static object Value(IntPtr h, string name, string where) {
    for (int attempt = 0; attempt < 5; attempt++) {
      int type; int len = 0;
      int c = RegQueryValueExW(h, name, IntPtr.Zero, out type, null, ref len);
      if (c == ERROR_FILE_NOT_FOUND) return null;
      if (c != 0 && c != ERROR_MORE_DATA) throw Err("чтение значения [" + name + "]", where, c);
      byte[] d = new byte[len + 2]; int len2 = len;
      c = RegQueryValueExW(h, name, IntPtr.Zero, out type, d, ref len2);
      if (c == ERROR_MORE_DATA) continue;   // значение выросло между вызовами: прочитать ещё раз
      if (c != 0) throw Err("чтение значения [" + name + "]", where, c);
      switch (type) {
        case 1: case 2: { string t = Encoding.Unicode.GetString(d, 0, len2 - (len2 % 2)); return (t.Length > 0 && t[t.Length - 1] == '\0') ? t.Substring(0, t.Length - 1) : t; }
        case 7: return Multi(Encoding.Unicode.GetString(d, 0, len2 - (len2 % 2)));
        case 4: if (len2 != 4) throw Err("REG_DWORD длиной " + len2 + " байт, значение [" + name + "]", where, 13); return BitConverter.ToInt32(d, 0);
        case 11: if (len2 != 8) throw Err("REG_QWORD длиной " + len2 + " байт, значение [" + name + "]", where, 13); return BitConverter.ToInt64(d, 0);
        default: byte[] b = new byte[len2]; Array.Copy(d, b, len2); return b;
      }
    }
    throw Err("чтение значения [" + name + "] (размер всё время меняется)", where, ERROR_MORE_DATA);
  }
  // REG_MULTI_SZ разбирается так же, как в .NET RegistryKey.GetValue (пустые строки в середине сохраняются, завершающий 0 нет)
  static string[] Multi(string t) {
    List<string> r = new List<string>(); int cur = 0, len = t.Length;
    while (cur < len) {
      int nx = cur; while (nx < len && t[nx] != '\0') nx++;
      if (nx < len) { if (nx - cur > 0) r.Add(t.Substring(cur, nx - cur)); else if (nx != len - 1) r.Add(String.Empty); }
      else r.Add(t.Substring(cur, len - cur));
      cur = nx + 1;
    }
    return r.ToArray();
  }
  static string Str(IntPtr p) { if (p == IntPtr.Zero) return ""; string s = Marshal.PtrToStringUni(p); GlobalFree(p); return s; }
  // WinHTTP: прокси по умолчанию (netsh winhttp set proxy). [0] тип доступа (1 = напрямую), [1] прокси. Ошибка = исключение.
  public static string[] WinHttpDefault() {
    WINHTTP_PROXY_INFO p = new WINHTTP_PROXY_INFO();
    if (!WinHttpGetDefaultProxyConfiguration(ref p)) { int c = Marshal.GetLastWin32Error(); throw Err("WinHttpGetDefaultProxyConfiguration", "", c); }
    string proxy = Str(p.lpszProxy); Str(p.lpszProxyBypass);
    return new string[] { p.dwAccessType.ToString(), proxy };
  }
  // WinHTTP: настройки прокси текущего пользователя (их же пишет netsh winhttp set advproxy setting-scope=user).
  // [0] автообнаружение 1/0, [1] адрес PAC, [2] прокси. Ошибка = исключение.
  public static string[] WinHttpUser() {
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG p = new WINHTTP_CURRENT_USER_IE_PROXY_CONFIG();
    if (!WinHttpGetIEProxyConfigForCurrentUser(ref p)) { int c = Marshal.GetLastWin32Error(); throw Err("WinHttpGetIEProxyConfigForCurrentUser", "", c); }
    string pac = Str(p.lpszAutoConfigUrl); string proxy = Str(p.lpszProxy); Str(p.lpszProxyBypass);
    return new string[] { p.fAutoDetect ? "1" : "0", pac, proxy };
  }
}
'@
  function global:RegSubKeysStrict([string]$path, [string[]]$values = @()) {
    # Подключи ключа HKCU:\... или HKLM:\...: $null = ключа нет; иначе массив объектов
    # { Name = полный путь подключа; Child = имя подключа; <имя значения> = значение или $null (значения нет) }
    if ($path -notmatch '^(HKCU|HKLM):\\(.+)$') { throw "СТОП: неизвестный раздел реестра $path" }
    $root = $Matches[1]; $sub = $Matches[2]
    $full = $(if ($root -eq 'HKCU') { 'HKEY_CURRENT_USER' } else { 'HKEY_LOCAL_MACHINE' }) + '\' + $sub
    try {
      $h = [FiReg73]::Open($root, $sub)
      if ($h -eq [IntPtr]::Zero) { return $null }      # только коды 2/3
      $o = New-Object System.Collections.Generic.List[object]
      try {
        foreach ($n in [FiReg73]::SubKeyNames($h, $full)) {
          $c = [FiReg73]::OpenChild($h, $n, $full)       # любой код, кроме 0 (и 2: подключ исчез во время чтения) = СТОП
          try {
            $e = [ordered]@{ Name = "$full\$n"; Child = $n }
            foreach ($v in $values) { $e[$v] = [FiReg73]::Value($c, $v, "$full\$n") }
            $o.Add([pscustomobject]$e)
          } finally { [FiReg73]::Close($c) }
        }
      } finally { [FiReg73]::Close($h) }
      return ,$o.ToArray()
    } catch {
      $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }
      throw "СТОП: реестр $path не читается: $($x.Message -replace '^СТОП: ', '')"
    }
  }
  function global:RegValuesStrict([string]$path, [string[]]$values) {
    # Значения одного ключа: $null = ключа нет; иначе hashtable имя -> значение ($null = значения нет).
    # Пустой список имён = все значения ключа. Любая другая ошибка = СТОП
    if ($path -notmatch '^(HKCU|HKLM):\\(.+)$') { throw "СТОП: неизвестный раздел реестра $path" }
    $root = $Matches[1]; $sub = $Matches[2]
    $full = $(if ($root -eq 'HKCU') { 'HKEY_CURRENT_USER' } else { 'HKEY_LOCAL_MACHINE' }) + '\' + $sub
    try {
      $h = [FiReg73]::Open($root, $sub)
      if ($h -eq [IntPtr]::Zero) { return $null }
      try {
        $r = @{}
        $names = if ($values.Count) { $values } else { [FiReg73]::ValueNames($h, $full) }
        foreach ($v in $names) { $r[$v] = [FiReg73]::Value($h, $v, $full) }
        return $r
      } finally { [FiReg73]::Close($h) }
    } catch {
      $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }
      throw "СТОП: реестр $path не читается: $($x.Message -replace '^СТОП: ', '')"
    }
  }
  function global:RegTreeStrict([string]$path) {
    # Вся ветка (ключ и все подключи, все значения) строками «KEY <путь>» и «VAL <путь> [имя] = значение»
    # для снимков «до/после». $null = ключа нет. Обход без вложенных функций (их имя мог бы перекрыть псевдоним)
    if ($path -notmatch '^(HKCU|HKLM):\\(.+)$') { throw "СТОП: неизвестный раздел реестра $path" }
    $root = $Matches[1]
    $pre = $(if ($root -eq 'HKCU') { 'HKEY_CURRENT_USER' } else { 'HKEY_LOCAL_MACHINE' })
    $out = New-Object System.Collections.Generic.List[string]
    $todo = New-Object System.Collections.Generic.Stack[string]
    $todo.Push($Matches[2])
    try {
      $first = $true
      while ($todo.Count -gt 0) {
        $sub = $todo.Pop(); $full = "$pre\$sub"
        $h = [FiReg73]::Open($root, $sub)
        if ($h -eq [IntPtr]::Zero) {
          if ($first) { return $null }
          throw "подключ $full исчез во время чтения"
        }
        $first = $false
        try {
          $out.Add("KEY $full")
          foreach ($n in [FiReg73]::ValueNames($h, $full)) {
            $v = [FiReg73]::Value($h, $n, $full)
            if ($null -eq $v) { throw "значение [$n] ключа $full исчезло во время чтения" }
            $out.Add("VAL $full [$n] = $v")
          }
          foreach ($n in [FiReg73]::SubKeyNames($h, $full)) { $todo.Push("$sub\$n") }
        } finally { [FiReg73]::Close($h) }
      }
      return ,$out.ToArray()
    } catch {
      $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }
      throw "СТОП: реестр $path не читается: $($x.Message -replace '^СТОП: ', '')"
    }
  }
  function global:EnvRegStrict([string]$name, [string]$scope) {
    # Постоянная переменная окружения пользователя (HKCU\Environment) или машины (Session Manager\Environment),
    # как она записана (без раскрытия %VAR%). $null = не задана. Ошибка чтения = СТОП с кодом (вместо [Environment]::GetEnvironmentVariable:
    # везде одно строгое чтение реестра; ключа Environment нет = тоже СТОП, он есть всегда)
    $k = if ($scope -eq 'User') { 'HKCU:\Environment' } elseif ($scope -eq 'Machine') { 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' } else { throw "СТОП: неизвестная область $scope" }
    $v = RegValuesStrict $k @($name)
    if ($null -eq $v) { throw "СТОП: ключ $k не найден" }
    return $v[$name]
  }
  function global:PathStrict([string]$path) {
    # $false = файла/папки нет; $true = есть (файл или папка); нет доступа, неверный путь, любая ошибка = СТОП
    try {
      if (-not [System.IO.Path]::IsPathRooted($path)) { $path = [System.IO.Path]::Combine((Get-Location -PSProvider FileSystem).ProviderPath, $path) }   # .NET считает от своей папки, не от Set-Location
      $null = [System.IO.File]::GetAttributes($path); return $true
    }
    catch {
      $e = $_.Exception; if ($e -is [System.Management.Automation.MethodInvocationException] -and $e.InnerException) { $e = $e.InnerException }
      if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { return $false }
      throw "СТОП: $path не читается: $($e.GetType().FullName): $($e.Message)"
    }
  }
  function global:DirStrict([string]$path) {
    # $false = папки нет; $true = папка есть; нет доступа, ошибка или на этом месте файл = СТОП
    try {
      if (-not [System.IO.Path]::IsPathRooted($path)) { $path = [System.IO.Path]::Combine((Get-Location -PSProvider FileSystem).ProviderPath, $path) }   # .NET считает от своей папки, не от Set-Location
      $a = [System.IO.File]::GetAttributes($path)
    }
    catch {
      $e = $_.Exception; if ($e -is [System.Management.Automation.MethodInvocationException] -and $e.InnerException) { $e = $e.InnerException }
      if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { return $false }
      throw "СТОП: $path не читается: $($e.GetType().FullName): $($e.Message)"
    }
    if (($a -band [System.IO.FileAttributes]::Directory) -eq 0) { throw "СТОП: $path существует, но это не папка" }
    return $true
  }
  function global:ListStrict([string]$path, [string]$pattern, [string]$kind) {
    # Содержимое СУЩЕСТВУЮЩЕЙ папки (полные пути): kind = dirs | files | all. Любая ошибка = СТОП, не «пусто»
    try {
      if (-not [System.IO.Path]::IsPathRooted($path)) { $path = [System.IO.Path]::Combine((Get-Location -PSProvider FileSystem).ProviderPath, $path) }   # .NET считает от своей папки, не от Set-Location
      if ($kind -eq 'dirs') { return ,([System.IO.Directory]::GetDirectories($path, $pattern)) }
      if ($kind -eq 'files') { return ,([System.IO.Directory]::GetFiles($path, $pattern)) }
      return ,([System.IO.Directory]::GetFileSystemEntries($path, $pattern))
    } catch {
      $e = $_.Exception; if ($e -is [System.Management.Automation.MethodInvocationException] -and $e.InnerException) { $e = $e.InnerException }
      throw "СТОП: содержимое папки $path не читается: $($e.GetType().FullName): $($e.Message)"
    }
  }
  function global:Find-Python314 {
    # Все известные мне способы найти уже установленный Python 3.14 или его остатки. Только чтение.
    # Любая находка или невозможность проверить = неоднозначность = СТОП до установщика.
    # rev7.2: каждый источник читается строго (RegSubKeysStrict/DirStrict/ListStrict): ключа или папки нет =
    # норма; ошибка доступа, перечисления или чтения = находка «проверить не удалось» (тоже СТОП), а не «нет».
    $f = New-Object System.Collections.Generic.List[string]
    # 1. PEP 514: любой поставщик (PythonCore, ContinuumAnalytics, ...) с тегом 3.14*
    foreach ($root in 'HKCU:\Software\Python', 'HKLM:\SOFTWARE\Python', 'HKLM:\SOFTWARE\WOW6432Node\Python') {
      try {
        $cos = RegSubKeysStrict $root
        if ($null -ne $cos) {
          foreach ($co in $cos) {
            $tags = RegSubKeysStrict "$root\$($co.Child)"
            if ($null -eq $tags) { throw "ключ $($co.Name) исчез во время чтения" }
            foreach ($tag in $tags) { if ($tag.Child -match '^3\.14') { $f.Add("PEP 514: $($tag.Name)") } }
          }
        }
      } catch { $f.Add("PEP 514: $root проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
    }
    # 2. Видимые записи «Программы и компоненты» (3 ветки)
    foreach ($u in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
      try {
        $es = RegSubKeysStrict $u 'DisplayName'     # массив целиком (не через конвейер); $null = ветки нет
        if ($null -ne $es) { foreach ($e in $es) { if ($e.DisplayName -match '^Python 3\.14') { $f.Add("Uninstall: $($e.Name) = $($e.DisplayName)") } } }
      } catch { $f.Add("Uninstall: $u проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
    }
    # 3. Windows Installer API (COM, только чтение): все продукты машины и текущего пользователя.
    #    Win32_Product НЕ используется: он запускает проверку/«восстановление» каждого MSI.
    try {
      $wi = New-Object -ComObject WindowsInstaller.Installer
      $codes = $wi.GetType().InvokeMember('Products', 'GetProperty', $null, $wi, $null)
      $nAll = 0
      foreach ($code in @($codes)) {
        $nAll++
        try { $name = $wi.GetType().InvokeMember('ProductInfo', 'GetProperty', $null, $wi, @($code, 'ProductName')) }
        catch { $f.Add("Windows Installer: имя продукта $code не читается: $($_.Exception.Message)"); continue }
        if ($name -match '^Python 3\.14') { $f.Add("Windows Installer: $code = $name") }
      }
      if ($nAll -eq 0) { $f.Add('Windows Installer: список продуктов пуст (так не бывает, проверка не сработала)') }
    } catch { $f.Add("Windows Installer: проверить не удалось: $($_.Exception.Message)") }
    # 4. То же через реестр Windows Installer (продукты машины и текущего пользователя)
    foreach ($pr in 'HKLM:\SOFTWARE\Classes\Installer\Products', 'HKCU:\Software\Microsoft\Installer\Products') {
      try {
        $es = RegSubKeysStrict $pr 'ProductName'
        if ($null -ne $es) { foreach ($e in $es) { if ($e.ProductName -match '^Python 3\.14') { $f.Add("Installer\Products: $($e.Name) = $($e.ProductName)") } } }
      } catch { $f.Add("Installer\Products: $pr проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
    }
    # 5. Кеш установщиков (Package Cache): папки v3.14.* с пакетами Python или сам установщик 3.14.
    #    Каждая папка кеша перечисляется строго: папка, которую прочитать не дали, = «проверить не удалось».
    $pyMsi = '^(core|exe|lib|dev|doc|tcltk|test|pip|launcher|path|appendpath|freethreaded|ucrt)(_d|_pdb)?\.msi$'
    foreach ($pcBase in $env:ProgramData, $env:LOCALAPPDATA) {
      $pc = "$pcBase\Package Cache"
      try {
        if ("$pcBase" -eq '') { throw 'переменная ProgramData/LOCALAPPDATA пуста' }
        if (DirStrict $pc) {
          foreach ($d in (ListStrict $pc '*' 'dirs')) {
            $files = ListStrict $d '*' 'files'
            $names = @(foreach ($x in $files) { [System.IO.Path]::GetFileName($x) })
            $exe314 = @($names | Where-Object { $_ -match '^python-3\.14.*\.exe$' })
            $msi = @($names | Where-Object { $_ -match $pyMsi })
            if ($exe314.Count -or ([System.IO.Path]::GetFileName($d) -match 'v3\.14\.' -and $msi.Count)) { $f.Add("Package Cache: $d") }
          }
        }
      } catch { $f.Add("Package Cache: $pc проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
    }
    # 6. Папки по умолчанию (установщик python.org, менеджер установки Python, старые пути): родительская
    #    папка читается строго, затем ищется маска
    $cands = @(@("$env:LOCALAPPDATA\Programs\Python", 'Python314*'), @("$env:ProgramFiles", 'Python314*'),
               @("$env:SystemDrive\", 'Python314*'), @("$env:LOCALAPPDATA\Python", 'pythoncore-3.14*'))
    if (${env:ProgramFiles(x86)}) { $cands += ,@("${env:ProgramFiles(x86)}", 'Python314*') }
    foreach ($c in $cands) {
      try {
        if ($c[0] -eq '' -or $c[0] -like '\*') { throw 'переменная окружения для этой папки пуста' }
        if (DirStrict $c[0]) { foreach ($x in (ListStrict $c[0] $c[1] 'all')) { $f.Add("папка: $x") } }
      } catch { $f.Add("папка: $($c[0])\$($c[1]) проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
    }
    # 7. Microsoft Store (текущий пользователь)
    try {
      foreach ($a in @(Get-AppxPackage -Name 'PythonSoftwareFoundation.Python.3.14*' -ErrorAction Stop)) { $f.Add("Microsoft Store: $($a.PackageFullName)") }
    } catch { $f.Add("Microsoft Store: проверить не удалось: $($_.Exception.Message)") }
    # 8. Что видит лаунчер py и что лежит в PATH (каждая существующая папка PATH читается строго)
    foreach ($l in @(RunOut $PYL -0p)) { if ($l -match '^\s*-V:3\.14') { $f.Add("py -0p: $($l.Trim())") } }
    foreach ($pp in @("$env:Path" -split ';')) {
      $q = $pp.Trim().Trim('"')
      if ($q -eq '') { continue }
      try { if (DirStrict $q) { foreach ($x in (ListStrict $q 'python3.14*.exe' 'files')) { $f.Add("PATH: $x") } } }
      catch { $f.Add("PATH: папка $q проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
    }
    return $f.ToArray()    # по одному элементу: @(Find-Python314) = список находок
  }

  # Единственное ожидаемое изменение реестра от установщика 3.14 (PEP 514, только HKCU)
  $global:REG_ADD_OK = '^KEY HKEY_CURRENT_USER\\Software\\Python$|^(KEY|VAL) HKEY_CURRENT_USER\\Software\\Python\\PythonCore( |$)|^(KEY|VAL) HKEY_CURRENT_USER\\Software\\Python\\PythonCore\\3\.14( |\\|$)'
  $global:REG_DEL_OK = '^KEY HKCU:\\Software\\Python MISSING$'

  # prefix npm из окружения запоминается ДО очистки: npm.cmd в обычном окне использовал бы его (шаг 1)
  $global:NPM_ENV_PFX = @(@(Get-ChildItem Env: | Where-Object { $_.Name -match '^npm_config_prefix$' } | ForEach-Object { $_.Value }) +
                          @('User', 'Machine' | ForEach-Object { EnvRegStrict 'npm_config_prefix' $_ }) |
                          Where-Object { "$_".Trim() -ne '' })
  # rev7.3: netsh.exe для проверки WinHTTP Advanced Proxy: путь из API Windows (не из переменных окружения), подпись Microsoft
  $global:NETSHEXE = [System.IO.Path]::Combine([Environment]::GetFolderPath('System'), 'netsh.exe')
  $null = Assert-Signed $NETSHEXE '^CN=Microsoft Windows,' 'netsh.exe'
  # Окружение этого окна: убрать унаследованные PIP_* и npm_config_*, остановиться на прокси/сертификатах
  Clear-ToolEnv
  Assert-NetEnv

  # Python для проверок: существующий 3.12.10, только читает файлы (-I: без чужих настроек, -B: без .pyc)
  # Дальше все программы вызываются по полному пути, найденному и проверенному здесь,
  # а не по имени: подложенный позже в PATH файл с тем же именем не будет запущен.
  $global:PYL = (Get-Command py.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
  $null = Assert-Signed $PYL '^CN=Python Software Foundation,' 'лаунчер py'
  $global:CHKPY = RunOne $PYL -3.12 -I -c "import sys; print(sys.executable)"
  Need (Test-Path -LiteralPath $CHKPY -PathType Leaf) "не найден $CHKPY"
  $v = RunOne $CHKPY -I -B -c "import platform, struct; print(platform.python_version(), struct.calcsize('P')*8)"
  Need ($v -eq '3.12.10 64') "Python для проверок: '$v', ожидается '3.12.10 64'"
  $null = Assert-Signed $CHKPY '^CN=Python Software Foundation,' 'Python для проверок'

  # Node и npm: какие именно файлы будут запускаться
  $n = Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
  $global:NODEEXE = $n.Source
  $global:NODEDIR = Split-Path -Parent $NODEEXE
  $nodeh = Assert-Signed $NODEEXE '^CN=OpenJS Foundation, O=OpenJS Foundation,' 'node.exe'
  # node.exe из официального node-v24.18.1-win-x64.zip (= из node-v24.18.1-x64.msi, проверено на VM);
  # SHA-256 архивов сверены с SHASUMS256.txt, подписанным ключом выпуска Node.js DD792F59…0DDBF2B7
  Need ($nodeh -eq 'ac51903c4c111815d52280b1fdcc8da067cbb37e2fe1a765097b85c3292c8582') "node.exe не из официального Node 24.18.1 win-x64: SHA-256 $nodeh"
  Need ((RunOne $NODEEXE -p "process.execPath") -eq $NODEEXE) "node.exe сообщает другой путь"
  $global:NODESHA = 'ac51903c4c111815d52280b1fdcc8da067cbb37e2fe1a765097b85c3292c8582'   # = $nodeh, проверено строкой выше
  # npm запускается ТОЛЬКО через NpmRun/NpmOut/NpmOne/NpmPrefix (Assert-NodeNpm, затем $NODEEXE $NPMCLI).
  # npm.cmd и npm.ps1 не запускаются никогда:
  # они сами выбирают npm-cli.js (если в <prefix>\node_modules\npm есть другой npm, запускают его).
  $global:NPMDIR = Join-Path $NODEDIR 'node_modules\npm'
  $global:NPMCLI = Join-Path $NPMDIR 'bin\npm-cli.js'
  $global:NPMPFX = Join-Path $NPMDIR 'bin\npm-prefix.js'
  $global:NPMSELF = '26d423cde0e46ba9fb9888877da107f08f54723254d74e444a06d5d4f43d9188'
  # npm.cmd и npm.ps1 рядом с node.exe: обычные файлы (не ссылки) и SHA-256 = официальный Node 24.18.1 win-x64
  $global:NPMCMD = Join-Path $NODEDIR 'npm.cmd'
  $wrappers = [ordered]@{
    'npm.cmd' = '21b46c69ad6e2f231f02a9e120f4ba6c8e75fef5a45637103002eab99f888ab8'
    'npm.ps1' = 'e8aedc8c76d6cb9423b70ede071228f7cb1644094c114b8721ae6d121100d4fe'
  }
  foreach ($w in $wrappers.Keys) {
    $wp = Join-Path $NODEDIR $w
    $wi = Get-Item -LiteralPath $wp -Force -ErrorAction Stop
    Need (-not $wi.PSIsContainer -and -not ($wi.Attributes -band [IO.FileAttributes]::ReparsePoint)) "$wp не обычный файл (ссылка/каталог)"
    $wh = (Get-FileHash -Algorithm SHA256 -LiteralPath $wp).Hash.ToLower()
    Need ($wh -eq $wrappers[$w]) "$wp не из официального Node 24.18.1: SHA-256 $wh, ожидается $($wrappers[$w])"
    "  ${w}: $wp | SHA-256 $wh (официальный)" | Log
  }
  # Что PowerShell и cmd.exe найдут по имени npm (см. Assert-NpmByName): только официальные npm, npm.cmd,
  # npm.ps1 из папки node.exe. Псевдоним, функция, любой другой файл или ошибка поиска = СТОП.
  $global:NPMWRAP = @{
    'npm'     = '13372aa943f8eb32c9a8b6f946ed6a49118edd60051321953288b1f35611aefb'
    'npm.cmd' = '21b46c69ad6e2f231f02a9e120f4ba6c8e75fef5a45637103002eab99f888ab8'
    'npm.ps1' = 'e8aedc8c76d6cb9423b70ede071228f7cb1644094c114b8721ae6d121100d4fe'
  }
  function global:Assert-NpmByName {
    # Имена, под которыми npm запускается по имени: npm, npm.ps1 и npm + каждое расширение PATHEXT
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($x in @('', '.ps1', '.com', '.exe', '.bat', '.cmd') + @("$env:PATHEXT".Split(';'))) {
      $nm = 'npm' + $x.Trim().ToLowerInvariant()
      if (($x -eq '' -or $x.Trim() -ne '') -and -not $names.Contains($nm)) { $names.Add($nm) }
    }
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($nm in $names) {
      # Модульное имя: функция Get-Command из профиля не может подменить поиск
      $gcErr = $null
      $r = @(Microsoft.PowerShell.Core\Get-Command -Name $nm -All -ErrorAction SilentlyContinue -ErrorVariable gcErr)
      foreach ($er in @($gcErr)) {
        # допустимо только «команда не найдена»; любая другая ошибка = проверить не удалось = СТОП
        Need ("$($er.FullyQualifiedErrorId)" -like 'CommandNotFoundException*') "поиск npm по имени ${nm} не удался: $($er.FullyQualifiedErrorId): $($er.Exception.Message)"
      }
      foreach ($c in $r) { $found.Add($c) }
      # cmd.exe сначала ищет в текущей папке
      $here = [IO.Path]::Combine((Get-Location).ProviderPath, $nm)
      Need (-not [IO.File]::Exists($here) -and -not [IO.Directory]::Exists($here)) "в текущей папке есть $here (cmd.exe запустил бы его вместо npm из папки node.exe)"
    }
    $seen = @{}
    foreach ($c in $found) {
      $t = "$($c.CommandType)"
      $src = if ($t -ceq 'Application' -or $t -ceq 'ExternalScript') { "$($c.Source)" } else { '' }
      "  по имени npm найдено: $t $($c.Name) $src" | Log
      Need ($t -ceq 'Application' -or $t -ceq 'ExternalScript') "npm переопределён: $t $($c.Name) (псевдоним/функция/командлет)"
      Need ($src -ne '') "у найденного по имени npm нет пути: $t $($c.Name)"
      $full = [IO.Path]::GetFullPath($src)
      Need ([IO.Path]::GetDirectoryName($full).TrimEnd('\') -ieq $NODEDIR.TrimEnd('\')) "по имени npm находится $src не из папки node.exe ($NODEDIR)"
      $leaf = [IO.Path]::GetFileName($full).ToLowerInvariant()
      Need ($NPMWRAP.ContainsKey($leaf)) "по имени npm находится ${full}: такого файла нет в официальном Node 24.18.1 (допустимы только npm, npm.cmd, npm.ps1)"
      $fi = Get-Item -LiteralPath $full -Force -ErrorAction Stop
      Need (-not $fi.PSIsContainer -and -not ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint)) "$full не обычный файл (ссылка/каталог)"
      $fh = (Get-FileHash -Algorithm SHA256 -LiteralPath $full).Hash.ToLower()
      Need ($fh -eq $NPMWRAP[$leaf]) "$full не из официального Node 24.18.1: SHA-256 $fh"
      $seen[$leaf] = $true
    }
    Need ($seen.ContainsKey('npm.cmd') -and $seen.ContainsKey('npm.ps1')) "по имени npm не нашлись npm.cmd и npm.ps1 из папки node.exe ($NODEDIR); найдено: $($found.Count)"
    "  поиск по имени npm: имён $($names.Count), найдено $($found.Count), всё из $NODEDIR и официальное" | Log
  }
  Assert-NpmByName
  $global:NPMBUILTIN = Join-Path $NPMDIR 'npmrc'
  # Свои пустые файлы настроек npm вместо пользовательского и глобального (их содержимое npm не прочитает)
  $global:NPMUSER = 'D:\crypto_platform\isolated_user.npmrc'
  $global:NPMGLOBAL = 'D:\crypto_platform\isolated_global.npmrc'
  foreach ($x in $NPMUSER, $NPMGLOBAL) { [IO.File]::WriteAllText($x, '') }
  $global:NPMBASE = @("--userconfig=$NPMUSER", "--globalconfig=$NPMGLOBAL", '--cache=D:\crypto_platform\.npm-cache')

  # Выбранный вариант: Python 3.14.11 в явную папку
  $global:PYVER = '3.14.11'
  $global:PYTARGET = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python314'
  $global:PYEXE = Join-Path $PYTARGET 'python.exe'
  $global:REQ = 'requirements-py314.lock'
  "PYL=$PYL CHKPY=$CHKPY NODEEXE=$NODEEXE NPMCLI=$NPMCLI PYVER=$PYVER PYTARGET=$PYTARGET REQ=$REQ" | Log
  Assert-Commands      # все функции инструкции определены, ни одна команда не перекрыта
  "  команды окна: $($OWNCMDS.Count) функций инструкции и $($PSCMDS.Count) команд PowerShell из $PSHOME, перекрытий нет" | Log
  Ok 0
  }
}
```

## Шаг 1. SHA-256 файлов и пустая папка

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { try { LogW ('СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', '')) } catch {}; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  $expected = [ordered]@{
    'requirements-py314.lock' = '8e7591de58fddce4c584f12e2079b750d74be3677f8c62e1f9fdea4c427271de'
    'package.json'            = '1cfb1fa8b3897affc112d60a90589b9be269d77c690a4f688ce6da15b0ed9ab2'
    'package-lock.json'       = 'b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d'
    'verify_locks.py'         = 'f9d0e4b913a0d36f0aa150fd95464703186558ff738132cf553ca7ad716fbb2a'
  }
  foreach ($f in $expected.Keys) {
    Need (Test-Path -LiteralPath $f -PathType Leaf) "нет файла $f"
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower()
    Need ($h -eq $expected[$f]) "хеш $f = $h, ожидается $($expected[$f])"
    "OK  $f  $h" | Log
  }
  foreach ($p in '.npmrc', '.npm-cache', 'npm-logs', '.venv', 'node_modules', 'python-3.14.11-amd64.exe', 'snapshot_before.json', 'snapshot_after.json', 'snapshot_required.txt') {
    Need (-not (PathStrict $p)) "в папке уже есть $p (папка должна быть чистой)"
  }
  Need (-not (PathStrict $PYTARGET)) "папка $PYTARGET уже существует"   # rev7.2: нет доступа = СТОП, а не «папки нет»

  # Ранняя проверка: нет ли на ПК Python 3.14 или его остатков (подробно в шаге 4; там она повторяется)
  $found = @(Find-Python314)
  foreach ($x in $found) { "  найдено: $x" | Log }
  Need ($found.Count -eq 0) "найдены следы Python 3.14 ($($found.Count)), см. строки «найдено» выше"

  # npm, который будет работать: все 1916 файлов совпадают с npm из официального Node 24.18.1 win-x64
  # (сам этот npm = npm-11.16.0.tgz с точностью до концов строк CRLF, пробелов в конце строк, 18 удалённых
  # тестовых файлов и пустого .npmrc; сверено пофайлово). Файл npmrc в корне npm (его кладёт установщик MSI)
  # в отпечаток не входит, его содержимое проверяет шаг 6. Плюс повторная сверка SHA-256 node.exe.
  Assert-NodeNpm
  # Какой npm-cli.js выбрал бы npm.cmd/npm.ps1 на этом ПК. Они берут prefix у npm-prefix.js (настройки
  # %USERPROFILE%\.npmrc, глобальный npmrc, встроенный npmrc) или из переменной npm_config_prefix и,
  # если <prefix>\node_modules\npm\bin\npm-cli.js существует, запускают ЕГО. npm-prefix.js входит в
  # проверенный выше отпечаток; запускается проверенным node.exe; ничего не меняет, только печатает prefix.
  $pfx = @(@(NpmPrefix) + $NPM_ENV_PFX)
  foreach ($p in $pfx) {
    $cand = Join-Path $p 'node_modules\npm\bin\npm-cli.js'
    "  prefix npm: $p -> $cand" | Log
    if (PathStrict $cand) {   # rev7.2: нет доступа = СТОП, а не «файла нет»
      Need ([IO.Path]::GetFullPath($cand) -eq [IO.Path]::GetFullPath($NPMCLI)) "npm.cmd на этом ПК запустил бы другой npm: $cand (prefix $p), а не проверенный $NPMCLI"
    }
  }
  Ok 1
}
```

Запасной способ сверки: `certutil -hashfile <файл> SHA256`, сравнить глазами с таблицей.

## Шаг 2. Lock-файлы: структура и сверка с реестрами

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { try { LogW ('СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', '')) } catch {}; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  # 2.1 Офлайн: только 'имя==версия' + sha256; в package-lock 114 скачиваемых записей строго
  #     https://registry.npmjs.org/<имя>/-/<имя>-<версия>.tgz + sha512; 6 inBundle без своих URL;
  #     нет link/git/file/псевдонимов/hasInstallScript; корень lock = package.json; в package.json нет scripts.
  Run $CHKPY -I -B verify_locks.py locks . "--req=$REQ"
  # 2.2 Онлайн, только чтение: каждый хеш = PyPI / npm registry; колёса подходят для CPython 3.14.11 win_amd64;
  #     нет отозванных файлов и известных уязвимостей по PyPI; os/cpu и отсутствие install-скриптов по registry.
  Run $CHKPY -I -B verify_locks.py registry . "--req=$REQ" "--py=$PYVER"
  Ok 2
}
```

## Шаг 3. Снимок «до»

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { try { LogW ('СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', '')) } catch {}; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  $py312base = RunOne $PYL -3.12 -I -c "import sys; print(sys.base_prefix)"
  # Здесь npm намеренно читает обычные настройки пользователя: нужна та глобальная папка, которой он
  # реально пользуется. Команды только читают; уведомление об обновлении (сетевой запрос) выключено;
  # --logs-max=0 и свой кеш: npm не пишет журнал в %LOCALAPPDATA%\npm-cache (найдено на VM: иначе
  # каждая команда npm оставляет там файл _logs\*.log, и снимок «после» честно останавливается).
  $global:NPMRO = @('--update-notifier=false', '--audit=false', '--fund=false', '--logs-max=0', '--cache=D:\crypto_platform\.npm-cache')
  Assert-NodeNpm
  $npmPrefix = NpmOne config get prefix @NPMRO
  # Обязательные пути: должны существовать, иначе СТОП
  $required = @($py312base, 'D:\crypto_paper', 'D:\crypto_paper\.venv', 'D:\crypto_paper\bot', $NODEDIR)
  # Необязательные: могут отсутствовать (запишутся как MISSING; появление = отличие в шаге 7)
  $optional = @("$env:APPDATA\Python", "$env:APPDATA\pip", "$env:ProgramData\pip", "$env:LOCALAPPDATA\pip",
                "$env:USERPROFILE\.npmrc", "$env:WINDIR\py.exe", "$env:WINDIR\pyw.exe",
                "$env:LOCALAPPDATA\Programs\Python\Launcher", $npmPrefix, "$env:LOCALAPPDATA\npm-cache")
  $required | Set-Content -Encoding UTF8 snapshot_required.txt
  $optional | Set-Content -Encoding UTF8 snapshot_optional.txt
  $required | ForEach-Object { "  обязательный путь: $_" } | Log
  $optional | ForEach-Object { "  необязательный путь: $_" } | Log
  $optArgs = @($optional | ForEach-Object { "--optional=$_" })
  Run $CHKPY -I -B verify_locks.py snapshot snapshot_before.json @required @optArgs '--exclude=D:\crypto_paper\data'
  (RegState) | Set-Content -Encoding UTF8 reg_before.txt
  (NpmOut ls -g --depth=0 @NPMRO) | Set-Content -Encoding UTF8 npm_global_before.txt
  (RunOut $PYL -0p) | Set-Content -Encoding UTF8 py_list_before.txt
  (ProductList) | Set-Content -Encoding UTF8 products_before.txt
  Ok 3
}
```

## Шаг 4. Установка Python 3.14.11

Ставится только для текущего пользователя, в явную пустую папку `$PYTARGET`, **без** лаунчера `py`, без PATH, без ассоциаций файлов и ярлыков. Существующий Python 3.12 и `.venv` старого бота не трогаются.

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { try { LogW ('СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', '')) } catch {}; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  $exe = 'python-3.14.11-amd64.exe'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -UseBasicParsing -Uri "https://www.python.org/ftp/python/3.14.11/$exe" -OutFile $exe
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLower()
  Need ($h -eq '6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae') "хеш установщика $h"
  $sig = Get-AuthenticodeSignature -LiteralPath $exe
  Need ($sig.Status -eq 'Valid') "подпись установщика: $($sig.Status) $($sig.StatusMessage)"
  Need ($sig.SignerCertificate.Subject -match '^CN=Python Software Foundation,') "подписант: $($sig.SignerCertificate.Subject)"
  "установщик: $h; подписант $($sig.SignerCertificate.Subject); отпечаток $($sig.SignerCertificate.Thumbprint)" | Log

  # До запуска: никакого Python 3.14 на ПК быть не должно. Проверено на Windows VM: если 3.14.x уже
  # установлен (любой областью), официальный установщик 3.14.11 его УДАЛЯЕТ/переустанавливает.
  # Find-Python314 ищет 8 способами (см. шаг 0 и раздел «Что проверяется перед установщиком»).
  # Любая находка, в том числе «проверить не удалось» = неоднозначно = СТОП. Ничего не удаляется.
  $found = @(Find-Python314)
  foreach ($x in $found) { "  найдено: $x" | Log }
  Need ($found.Count -eq 0) "найдены следы Python 3.14 ($($found.Count)), см. строки «найдено» выше"
  Need (-not (PathStrict $PYTARGET)) "папка $PYTARGET уже существует"   # rev7.2: нет доступа = СТОП, а не «папки нет»

  $argsInst = @('/quiet', '/log', '"D:\crypto_platform\python_install.log"', "TargetDir=`"$PYTARGET`"",
                'InstallAllUsers=0', 'PrependPath=0', 'AppendPath=0', 'Include_launcher=0', 'InstallLauncherAllUsers=0',
                'AssociateFiles=0', 'Shortcuts=0', 'Include_test=0', 'Include_doc=0', 'Include_tcltk=0',
                'Include_debug=0', 'Include_symbols=0')
  $p = Start-Process -FilePath (Resolve-Path -LiteralPath $exe).Path -ArgumentList $argsInst -Wait -PassThru
  Need ($p.ExitCode -eq 0) "установщик вернул $($p.ExitCode) (журнал: python_install.log)"

  # Где и что поставилось
  Need (Test-Path -LiteralPath $PYEXE -PathType Leaf) "нет $PYEXE"
  $pyh = Assert-Signed $PYEXE '^CN=Python Software Foundation,' 'python.exe 3.14.11'
  # SHA-256 python.exe из установщика 3.14.11 (взят из двух прогонов на Windows VM, см. отчёт rev6)
  Need ($pyh -eq 'fc50e7da042c5afdf66de615ddeb8aeea12bbfe098edd81b82340dbd9d8d0da6') "SHA-256 $PYEXE = $pyh, ожидается fc50e7da…d0da6"
  $info = @(RunOut $PYEXE -I -B -c "import sys, platform, struct; print(platform.python_version()); print(struct.calcsize('P')*8); print(sys.executable); print(sys.base_prefix)")
  "  $($info -join ' | ')" | Log
  Need ($info[0] -eq $PYVER) "версия $($info[0])"
  Need ($info[1] -eq '64') "разрядность $($info[1])"
  Need ($info[2] -eq $PYEXE) "sys.executable = $($info[2])"
  Need ($info[3] -eq $PYTARGET) "sys.base_prefix = $($info[3])"

  # Ничего лишнего: PATH, ассоциации, лаунчер и старый Python
  Compare-Lines (Get-Content -Encoding UTF8 reg_before.txt) (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр/PATH'
  Compare-Lines (Get-Content -Encoding UTF8 products_before.txt) (ProductList) $PROD_ADD_OK $null 'список установленных программ'
  Need ((RunOne $PYL -3.12 -I -c "import sys; print(sys.executable)") -eq $CHKPY) "py -3.12 теперь указывает не туда"
  foreach ($pp in @("$env:Path" -split ';')) {   # rev7.2: каждая существующая папка PATH читается строго
    $q = $pp.Trim().Trim('"')
    if ($q -ne '' -and (DirStrict $q)) { $px = ListStrict $q 'python3.14*.exe' 'files'; Need ($px.Count -eq 0) "python3.14 появился в PATH: $($px -join ', ')" }
  }
  Ok 4
}
```

## Шаг 5. Python: окружение, полнота, установка, `pip check`

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { try { LogW ('СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', '')) } catch {}; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  # Окружение pip. Унаследованные PIP_* (PIP_TARGET, PIP_PREFIX, PIP_USER, PIP_ROOT, PIP_INDEX_URL, ...)
  # уже убраны в шаге 0 и в начале этого шага.
  # Файлы настроек pip (глобальный ProgramData\pip\pip.ini, пользовательский, pip.ini внутри venv):
  # pip пропускает ВСЕ, только если PIP_CONFIG_FILE равен os.devnull, на Windows это строго 'nul'
  # (сравнение с учётом регистра; 'NUL' из редакции 5 НЕ срабатывал). --isolated этого не делает:
  # он пропускает переменные PIP_* и пользовательский файл, но глобальный и venv-файл читает.
  $env:PIP_CONFIG_FILE = 'nul'
  foreach ($ini in "$env:ProgramData\pip\pip.ini", "$env:APPDATA\pip\pip.ini", "$env:LOCALAPPDATA\pip\pip.ini", "$env:USERPROFILE\pip\pip.ini", "$env:USERPROFILE\pip.ini") {
    if (Test-Path -LiteralPath $ini) { "  существует $ini (не читается: PIP_CONFIG_FILE=nul)" | Log }
  }

  Run $PYEXE -I -B -m venv .venv          # venv создаёт именно 3.14.11 по полному пути
  $vpy = (Resolve-Path -LiteralPath '.\.venv\Scripts\python.exe').Path
  $vi = @(RunOut $vpy -I -B -c "import sys, platform; print(platform.python_version()); print(sys.base_prefix); print(sys.prefix)")
  "  venv: $($vi -join ' | ')" | Log
  Need ($vi[0] -eq $PYVER -and $vi[1] -eq $PYTARGET) "venv создан не тем интерпретатором: $($vi -join ' | ')"
  # Общие флаги каждого вызова pip: -I (Python без PYTHON* и пользовательского site-packages),
  # --isolated (pip без PIP_* и пользовательского файла), --require-virtualenv (только внутри venv)
  $pipbase = @('-I', '-m', 'pip', '--isolated', '--require-virtualenv', '--disable-pip-version-check', '--no-input')
  Run $vpy @pipbase --version             # pip из комплекта 3.14.11, НЕ обновлять
  # Доказательство изоляции до установки: pip не видит ни одной настройки ни из файлов, ни из окружения
  $cfg = @(RunOut $vpy @pipbase config list | Where-Object { "$_".Trim() -ne '' })
  Need ($cfg.Count -eq 0) "pip видит настройки: $($cfg -join '; ')"
  (RunOut $vpy @pipbase config debug) | ForEach-Object { "  pip config debug: $_" } | Log
  $pe = @(Get-ChildItem Env: | Where-Object { $_.Name -match '^PIP_' -and $_.Name -ne 'PIP_CONFIG_FILE' } | ForEach-Object Name)
  Need ($pe.Count -eq 0) "в окружении есть переменные pip: $($pe -join ', ')"

  $pipargs = $pipbase + @('install', '--no-cache-dir', '--progress-bar', 'off',
               '--index-url', 'https://pypi.org/simple', '--require-hashes', '--only-binary=:all:', '-r', $REQ)

  # 5.1 Доказательство полноты: сухой прогон БЕЗ --no-deps. pip сам разрешает зависимости по метаданным;
  #     в режиме --require-hashes любая зависимость не из lock (или не та версия/хеш) = ошибка.
  Run $vpy @pipargs --dry-run --report pip_dryrun_report.json --log pip_dryrun.log
  Run $CHKPY -I -B verify_locks.py pip-report . pip_dryrun_report.json "--req=$REQ" "--py=$PYVER"
  Run $CHKPY -I -B verify_locks.py log-hosts pip_dryrun.log pypi.org files.pythonhosted.org

  # 5.2 Установка теми же флагами (тоже без --no-deps)
  Run $vpy @pipargs --log pip_install.log
  Run $CHKPY -I -B verify_locks.py log-hosts pip_install.log pypi.org files.pythonhosted.org

  # 5.3 Обязательные условия успеха
  Run $vpy @pipbase check
  Run $vpy -I -B verify_locks.py venv-match . "--req=$REQ" "--py=$PYVER" "--base=$PYTARGET"
  Run $vpy -I -B -c "import fastapi, starlette, uvicorn, pydantic, sqlalchemy, psycopg, alembic, httpx, websockets, numpy, pandas, pytest; print('imports ok')"
  $impl = RunOne $vpy -I -B -c "import psycopg; print(psycopg.pq.__impl__)"
  Need ($impl -eq 'binary') "psycopg.pq.__impl__ = $impl, ожидается binary"
  Ok 5
}
```

## Шаг 6. npm: установка без скриптов

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { try { LogW ('СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', '')) } catch {}; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  Assert-NodeNpm                   # node.exe и все файлы npm те же, что проверены (запускается именно npm-cli.js)
  $nv = RunOne $NODEEXE --version
  Need ($nv -eq 'v24.18.1') "Node $nv, нужен v24.18.1"
  $plat = RunOne $NODEEXE -p "process.platform + ' ' + process.arch"
  Need ($plat -eq 'win32 x64') "платформа Node: $plat"
  # Окружение: унаследованные npm_config_* (любой регистр) убраны в начале шага; прокси/сертификаты/NODE_OPTIONS = СТОП
  # Настройки npm берутся только из трёх источников под нашим контролем:
  #  (1) встроенный файл npm (разрешена только строка prefix=, проверяет npm-config);
  #  (2) файл проекта D:\crypto_platform\.npmrc с фиксированным текстом ниже;
  #  (3) флаги командной строки $NPMBASE: пустые userconfig/globalconfig (свои файлы вместо
  #      %USERPROFILE%\.npmrc и <prefix>\etc\npmrc), кеш внутри проекта.
  # Любой другой источник (env, user, global) или любое критичное значение не то = СТОП (npm-config).
  $npmrc = "registry=https://registry.npmjs.org/`nstrict-ssl=true`nignore-scripts=true`naudit=false`nfund=false`nupdate-notifier=false`nallow-git=none`n"
  [IO.File]::WriteAllText('D:\crypto_platform\.npmrc', $npmrc)
  foreach ($x in "$env:USERPROFILE\.npmrc", (Join-Path (NpmOne config get prefix "--userconfig=$NPMUSER" @NPMRO) 'etc\npmrc')) {
    if (Test-Path -LiteralPath $x) { "  существует $x (не читается: --userconfig/--globalconfig на свои пустые файлы)" | Log }
  }
  (NpmOut config ls -l --json @NPMBASE) | Set-Content -Encoding UTF8 npm_config.json
  (NpmOut config ls @NPMBASE) | Set-Content -Encoding UTF8 npm_config_ls.txt
  Run $CHKPY -I -B verify_locks.py npm-config npm_config.json npm_config_ls.txt "--userconfig=$NPMUSER" "--globalconfig=$NPMGLOBAL" `
      '--project=D:\crypto_platform\.npmrc' '--cache=D:\crypto_platform\.npm-cache' "--builtin=$NPMBUILTIN"
  # Те же ключевые значения ещё раз, прямо у npm
  Need ((NpmOne config get strict-ssl @NPMBASE) -eq 'true') "strict-ssl не true"
  Need ((NpmOne config get ignore-scripts @NPMBASE) -eq 'true') "ignore-scripts не включён"
  Need ((NpmOne config get registry @NPMBASE) -eq 'https://registry.npmjs.org/') "registry не npmjs"
  Need ((NpmOne config get allow-git @NPMBASE) -eq 'none') "allow-git не none"
  # Состав node_modules зависит от версии npm: npm 10 ставит 59 пакетов, npm 11.16.0 (в Node 24.18.1) ставит 56
  # (проверено на настоящей Windows). Проверка ниже повторяет правила npm 11, поэтому нужен ровно 11.16.0.
  $npmv = NpmOne --version @NPMBASE
  Need ($npmv -eq '11.16.0') "npm $npmv, проверка рассчитана на npm 11.16.0"

  # 6.1 Установка строго по package-lock.json; npm сверяет sha512 каждого архива; при расхождении
  #     package.json и lock npm ci останавливается и lock не меняет
  NpmRun ci @NPMBASE --ignore-scripts --strict-ssl=true --include=dev --include=optional --no-audit --no-fund --logs-dir .\npm-logs --registry=https://registry.npmjs.org/

  # 6.2 Проверки
  $logs = @(Get-ChildItem -LiteralPath .\npm-logs -Filter *.log)
  Need ($logs.Count -ge 1) "нет лога npm"
  foreach ($l in $logs) { Run $CHKPY -I -B verify_locks.py log-hosts $l.FullName registry.npmjs.org }
  Run $CHKPY -I -B verify_locks.py npm-tree . --os=win32 --cpu=x64 "--node=$($nv.TrimStart('v'))" `
      --require=@next/swc-win32-x64-msvc --require=@next/safe-image-optimization-win32-x64-msvc `
      --require=@tailwindcss/oxide-win32-x64-msvc --require=lightningcss-win32-x64-msvc --require=@img/sharp-win32-x64
  Run $CHKPY -I -B verify_locks.py npm-scripts .
  NpmRun ls --all @NPMBASE
  NpmRun ls next postcss @NPMBASE               # next@16.5.2 со своим postcss@8.5.23; корневой postcss@8.5.34
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath package-lock.json).Hash.ToLower()
  Need ($h -eq 'b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d') "package-lock.json изменился: $h"
  Ok 6
}
```

Что даёт и чего НЕ даёт `--ignore-scripts`. Флаг (и `ignore-scripts=true` в `.npmrc`) запрещает только запуск lifecycle-скриптов пакетов (`preinstall`/`install`/`postinstall` и т.п.) **во время установки**. Безопасность кода самих пакетов он не гарантирует: этот код выполнится позже, когда сервер или сборка Next.js его загрузят, и будет работать с правами пользователя. От подменённых архивов защищают `integrity` (sha512) в `package-lock.json` и сверка с registry в шаге 2, от известных уязвимостей частично помогает сверка с OSV; от вредоносной логики в честно опубликованной версии пакета не защищает ничто из этой инструкции. Отдельно: ни у одного пакета дерева нет `preinstall`/`install`/`postinstall` и `binding.gyp` (проверено по registry в шаге 2 и по установленным файлам в 6.2), поэтому отказ от скриптов ничего не ломает. Нативные части приходят готовыми бинарниками в пяти пакетах `win32-x64`, наличие каждого проверяется явно.

## Шаг 7. Снимок «после» и сравнение

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { try { LogW ('СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', '')) } catch {}; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  $required = @(Get-Content -Encoding UTF8 snapshot_required.txt)
  $optArgs = @(Get-Content -Encoding UTF8 snapshot_optional.txt | ForEach-Object { "--optional=$_" })
  Run $CHKPY -I -B verify_locks.py snapshot snapshot_after.json @required @optArgs '--exclude=D:\crypto_paper\data'
  Run $CHKPY -I -B verify_locks.py diff snapshot_before.json snapshot_after.json      # любое отличие = СТОП
  Compare-Lines (Get-Content -Encoding UTF8 reg_before.txt) (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр/PATH'
  Compare-Lines (Get-Content -Encoding UTF8 products_before.txt) (ProductList) $PROD_ADD_OK $null 'список установленных программ'
  # npm с теми же настройками, что в шаге 3
  Assert-NodeNpm
  Compare-Lines (Get-Content -Encoding UTF8 npm_global_before.txt) (NpmOut ls -g --depth=0 @NPMRO) $null $null 'глобальные npm-пакеты'
  $norm = { param($x) @($x | ForEach-Object { ($_ -replace '\*', ' ' -replace '\s+', ' ').Trim() } | Where-Object { $_ }) }
  Compare-Lines (& $norm (Get-Content -Encoding UTF8 py_list_before.txt)) (& $norm (RunOut $PYL -0p)) ('^-V:3\.14 ' + [regex]::Escape($PYEXE) + '$') $null 'список Python у лаунчера'
  Assert-NpmByName    # по имени npm по-прежнему только официальные npm, npm.cmd, npm.ps1 из папки node.exe
  Ok 7
}
```

Ожидаемое изменение в `py -0p`: появится строка `-V:3.14 …\Python314\python.exe` (старый лаунчер видит новую запись реестра). Следствие: голая команда `py` без версии начнёт запускать 3.14. Старый бот так не запускается: `start_bot.bat` и задача планировщика вызывают `.venv\Scripts\pythonw.exe` напрямую.

## Шаг 8. Результат

Прислать мне `install_log_*.txt`, `python_install.log*`, `pip_dryrun.log`, `pip_install.log`, `pip_dryrun_report.json`, `npm-logs\*.log`, `snapshot_*.json`, `reg_before.txt`. Установка закончена, только если в логе есть все строки `ШАГ 0: OK` … `ШАГ 7: OK`. Фаза 2 (код) начинается только после твоего отдельного «да».
