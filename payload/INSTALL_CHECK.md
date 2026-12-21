# Инструкция: проверка и установка зависимостей Фазы 1 (редакция 7.4, 20.12.2026)

**Выполнять только после твоего отдельного «да» на установку.** До этого ничего из этого файла не запускается: ни проверки, ни скачивания.

Выбрано: Python 3.14.11 (вариант B, 17.12 20:08), Node 24.24.0 (официальный, с npm 11.21.3; в редакции 7.4 вместо 24.18.1), lock-файлы `requirements-py314.lock` и `package-lock.json` (не менялись с редакции 5).

Что изменилось в редакции 7.4 против редакции 7.3 (независимый аудит 20.12, 17:06):

1. **Node 24.24.0 вместо 24.18.1** (npm 11.21.3 вместо 11.16.0). После 24.18.1 вышли три выпуска безопасности ветки 24 (24.22.1, 24.22.3, 24.24.0) с исправлениями TLS и HTTP/2 уровня High. Node 26.15.1 не выбран: `package.json` требует `engines` `>=24.18 <25`, переход на 26 означал бы правку `package.json` и `package-lock.json`. `package-lock.json` не менялся: `npm ci` с npm 11.16.0 и 11.21.3 дал одинаковое дерево (56 пакетов), lock-файл байт в байт тот же. Хеши `node.exe`, архивов zip и MSI, отпечаток файлов npm пересчитаны и сверены с `SHASUMS256.txt`, подписанным ключом выпускающего (gpgv, ключи из `nodejs/release-keys`). `npm.cmd`, `npm.ps1` и `npm` те же байты, что в 24.18.1.
2. **Реестр читается с явным представлением: 64-бит (`KEY_WOW64_64KEY`) или 32-бит (`KEY_WOW64_32KEY`), тот же флаг для каждого подключа.** Путей с `WOW6432Node` больше нет (Microsoft: ключ зарезервирован, представление задаётся флагом). Каждая строка снимка несёт представление. Источники, которые Windows разделяет (`HKLM\SOFTWARE`, `HKCU\Software\Classes\CLSID` и др.), читаются в обоих представлениях; `RegCloseKey` тоже проверяется.
3. **Один формат журнала: `D:\crypto_platform\install_log_<дата_время>.txt`**, и при ранней остановке тоже (в 7.3 был отдельный `install_log_<…>_STOP.txt`). В шаге 0 папка создаётся через .NET до первой записи и до `Set-Location` (в 7.3 `Set-Location` стоял раньше, и причина ранней остановки терялась). Во всех восьми блоках одинаковый `trap`; если журнал не записывается, на экран выводятся причина СТОП, путь журнала и причина ошибки записи.
4. **Снимки реестра без потерь:** строка `VAL|представление|ключ|имя|тип|длина|base64 байтов`, имена с `|`, `%`, переводами строки экранируются. Снимок значения не разбирает, а хранит тип и байты как есть (читаются через `NtQueryValueKey`, без обработки завершающих нулей, которую делают функции `Reg*Value*`), поэтому в снимок любое значение попадает точно. Там, где значение читается по имени и разбирается (`RegValuesStrict`, `RegSubKeysStrict`), строка нечётной длины, `NUL` внутри строки, DWORD/QWORD неверной длины = СТОП (7.3 молча отбрасывала нечётный байт). Изменённые строки снимка (`VAL|`, `ENV|`) пишутся в лог и в читаемом виде. Сравнение «до/после» учитывает регистр (7.3 сравнивала без учёта регистра). Ключ, изменившийся во время обхода (время последней записи, число подключей и значений до и после, второй проход по всей ветке), = СТОП.
5. **WinHTTP:** у `WinHttpGetIEProxyConfigForCurrentUser` код `ERROR_FILE_NOT_FOUND` = «настроек нет» (по документации Microsoft), остальные ошибки = СТОП. Тип доступа WinHTTP по умолчанию: только `NO_PROXY` без адреса = норма, `NAMED_PROXY` или неизвестный тип = СТОП. `GlobalFree` вызывается для каждой строки на всех путях, его результат проверяется. Вывод `netsh winhttp show advproxy` разбирается строго: ровно один JSON-объект, четыре обязательных поля `true/false`, неизвестное, повторённое или другое по регистру поле = СТОП. Адрес прокси или PAC при выключенном флаге не СТОП, а строка в логе «сохранён, выключен»: так отвечает настоящая Windows (Server 2025: адрес PAC остаётся после выключения), WinHTTP такой адрес не использует.
6. **Сертификаты:** снимок хранилищ `Root`, `AuthRoot`, `CA`, `TrustedPublisher`, `TrustedPeople`, `Disallowed` пользователя и машины в шаге 3, сравнение в шагах 4 и 7 (любое изменение = СТОП). `Assert-Signed` строит цепочку подписи и требует, чтобы корень был из разрешённого списка (OpenJS и PSF: Microsoft Identity Verification Root CA 2020, для PSF ещё DigiCert Trusted Root G4; `netsh.exe`: Microsoft Root Certificate Authority 2010), и проверяет цепочку метки времени. Хеш `netsh.exe` не закрепляется (меняется с обновлениями Windows).
7. **`Find-Python314`** читает PEP 514, «Программы и компоненты» и продукты Windows Installer в обоих представлениях; найденное помечается «(64-бит)» или «(32-бит)».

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
10. Подпись или SHA-256 у `py.exe`, Python 3.12.10, `node.exe`, `python.exe` 3.14.11, отпечаток файлов npm не те; SHA-256 `npm.cmd`/`npm.ps1` не как в официальном Node 24.24.0; цепочка подписи не строится или её корень не из разрешённого списка; по имени `npm` нашлось что-то не из папки `node.exe` или не официальный файл, или поиск не удался; `npm.cmd` на этом ПК запустил бы другой `npm-cli.js`.
11. Окно PowerShell открыто без `-NoProfile`, установлен перехват поиска команд, или команда инструкции перекрыта псевдонимом, функцией окна или командой модуля не из `$PSHOME`.
12. Ключ реестра изменился во время чтения (время последней записи или число подключей и значений не совпали, ключ исчез), значение не разбирается без потерь (строка нечётной длины, `NUL` внутри, DWORD/QWORD неверной длины), путь реестра указывает на `WOW6432Node` или представление не 32/64.
13. Изменилось любое из хранилищ сертификатов `Root`, `AuthRoot`, `CA`, `TrustedPublisher`, `TrustedPeople`, `Disallowed` (пользователь или машина) между шагом 3 и шагами 4/7, или хранилище не удалось прочитать.
14. WinHTTP или `netsh winhttp show advproxy` вернули то, что инструкция не умеет однозначно разобрать (неизвестный тип доступа, неизвестное или повторённое поле, не тот тип значения).

Как это сделано: каждый шаг это один блок `& { ... }`. Внешние программы запускаются только через `Invoke-Checked` (и короткие `Run`, `RunOut`, `RunOne` поверх неё). Она находит программу как приложение (`Get-Command -CommandType Application`) и запускает именно найденный объект (`& $cmd`), перед запуском ставит `$LASTEXITCODE` в заведомо невозможное значение, после запуска бросает исключение, если код не 0 или программа кода не вернула. `Need` бросает исключение при ложном условии. npm запускается только через `NpmRun`, `NpmOut`, `NpmOne`, `NpmPrefix`: каждая сначала вызывает `Assert-NodeNpm`. Окно открывается с `-NoProfile`, а `Assert-Commands` (конец шага 0 и перед каждым npm) проверяет, что ни `Need`, ни `Run`, ни одна другая команда инструкции не перекрыта псевдонимом или чужой функцией. Исключение обрывает весь блок, строка `ШАГ N: OK` печатается только последней строкой блока. **Следующий блок вставлять только после строки `ШАГ N: OK` от предыдущего.**

Что проверяется перед установщиком Python и чего проверка НЕ гарантирует. `Find-Python314` (шаг 0) ищет: ветки PEP 514 с тегом 3.14* у любого поставщика в HKCU и HKLM, каждую в 64- и 32-битном представлении реестра; записи «Программы и компоненты» `Python 3.14*` в HKCU и HKLM в обоих представлениях; продукты Windows Installer `Python 3.14*` через официальный COM-интерфейс (продукты машины и текущего пользователя; `Win32_Product` не используется, он запускает проверку MSI); то же по реестру Windows Installer; папки кеша установщиков `Package Cache` с `python-3.14*.exe` или MSI Python версии 3.14; папки по умолчанию (`%LOCALAPPDATA%\Programs\Python\Python314*`, `Program Files`, `C:\Python314*`, менеджер установки Python); пакеты Microsoft Store `PythonSoftwareFoundation.Python.3.14`; строки `-V:3.14` в `py -0p` и `python3.14*.exe` в PATH. Каждый источник читается строго (редакция 7.2): нет ключа или папки = норма, ошибка доступа, перечисления или чтения = находка «проверить не удалось» = СТОП. Ограничения: не находятся файлы Python, скопированные в нестандартную папку без какой-либо регистрации (проверено на VM: такие файлы не мешают установщику); не видны установки «только для себя» других пользователей Windows; Python внутри других программ (Anaconda, Visual Studio, IDE) находится, только если он зарегистрирован по PEP 514. Утверждать, что найдены абсолютно все остатки, нельзя; при любом сомнении шаг 4 останавливается.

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
| `node.exe` 24.24.0 | `48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e` + подпись OpenJS (цепочка до корня Microsoft Identity Verification Root CA 2020) | инструкция, шаг 0 и повторно в шагах 1, 3, 6, 7 | из официальных `node-v24.24.0-win-x64.zip` (`97cde0e6…561fc`) и `node-v24.24.0-x64.msi` (`50f26ad6…622c6`); их SHA-256 сверены с `SHASUMS256.txt`, подпись которого проверена ключом выпуска Node.js `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356` (Antoine du Hamel, есть в nodejs/release-keys) |
| файлы npm 11.21.3 в Node | отпечаток `1bf3a748…6174c` (1927 файлов, включая `bin\npm-cli.js`, который запускается) | инструкция, шаги 1, 3, 6, 7 (`npm-self`) | из тех же zip и MSI (совпадают); отличие от `npm-11.21.3.tgz` разобрано пофайлово в отчёте 7.4 |
| `npm.cmd`, `npm.ps1` рядом с `node.exe` | `21b46c69ad6e2f231f02a9e120f4ba6c8e75fef5a45637103002eab99f888ab8`, `e8aedc8c76d6cb9423b70ede071228f7cb1644094c114b8721ae6d121100d4fe` | инструкция, шаг 0 (не запускаются) | не изменились с 24.18.1; из официального `node-v24.24.0-win-x64.zip` (SHA-256 архива сверен с подписанным `SHASUMS256.txt`); из MSI: см. отчёт редакции 7 |
| `npm` (без расширения) рядом с `node.exe`, если есть | `13372aa943f8eb32c9a8b6f946ed6a49118edd60051321953288b1f35611aefb` | инструкция, шаги 0 и 7, `Assert-NpmByName` (не запускается) | из того же официального zip |
| `py.exe`, Python 3.12.10 | только подпись PSF (хеш пишется в лог) | инструкция, шаг 0 | уже стоят на ПК |
| Состав `node_modules`, RECORD в venv, снимки, реестр | — | инструкция, шаги 5–7 | вычисляется на месте |
| Всё остальное в отчёте (тесты, сценарии) | — | **только CI** (одноразовая VM), не инструкция | — |

Установщик Python: `https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe`, официальный SHA-256 `6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae` (ты подтвердил его независимо), подпись Authenticode «Python Software Foundation».

Node.js (если ещё не стоит; это отдельный пункт списка установок и отдельное «да»): официальный `node-v24.24.0-x64.msi` с nodejs.org, SHA-256 `50f26ad6f4edf20c2e85800d344addc9c8173b174c2920cb926d4514282622c6`. Если на ПК уже стоит другой Node (например, 24.18.1), шаг 0 остановится: нужен ровно 24.24.0. Инструкция проверяет уже установленный Node и не ставит его.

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
    # rev7.4: ОДНА схема журнала для всех шагов и всех остановок: файл D:\crypto_platform\install_log_<дата_время>.txt
    # (в корне папки, подкаталогов нет), UTF-8 без BOM, CRLF, пишется только .NET (File.AppendAllText). Папку создаёт
    # .NET (Directory.CreateDirectory) ДО первой записи. Не удалось записать = текст остановки и причина ошибки записи
    # показываются на экране через [Console] (.NET, не командами PowerShell: их мог подменить профиль).
    $f72 = 'D:\crypto_platform\install_log_' + [System.DateTime]::Now.ToString('yyyy-MM-dd_HHmmss') + '.txt'
    try {
      $null = [System.IO.Directory]::CreateDirectory('D:\crypto_platform')
      [System.IO.File]::AppendAllText($f72, 'ШАГ 0: остановлен до начала проверок' + "`r`n" + $stop72 + "`r`n", [System.Text.UTF8Encoding]::new($false))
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
  # Любая остановка (СТОП или ошибка PowerShell) пишется в журнал, затем блок прерывается. rev7.4: в trap только .NET
  # (работает, даже если функции инструкции ещё не определены); журнал не записался = причина видна на экране.
  trap { $m = 'СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', ''); if ('FiInput741' -as [type]) { $m += [FiInput741]::ReleaseAll() }; try { [System.IO.File]::AppendAllText($global:LOG, $m + "`r`n", [System.Text.UTF8Encoding]::new($false)) } catch { [System.Console]::WriteLine($m + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $global:LOG + ': ' + $_.Exception.Message + ']') }; break }
  # rev7.4: журнал задаётся и его папка создаётся ПЕРВЫМИ (в 7.3 сначала шёл Set-Location в D:\crypto_platform:
  # если папки не было, остановка не попадала ни в какой журнал).
  $global:LOG = 'D:\crypto_platform\install_log_' + [System.DateTime]::Now.ToString('yyyy-MM-dd_HHmmss') + '.txt'
  $global:UTF8NB = New-Object System.Text.UTF8Encoding $false
  $null = [System.IO.Directory]::CreateDirectory('D:\crypto_platform')
  # Все строки журнала пишутся одним способом (.NET): UTF-8 без BOM, концы строк CRLF (Tee-Object в 5.1 пишет UTF-16)
  function global:LogW([string[]]$lines) { [IO.File]::AppendAllText($global:LOG, (($lines -join "`r`n") + "`r`n"), $global:UTF8NB) }
  LogW "ШАГ 0: начало $([System.DateTime]::Now.ToString('s')); журнал $global:LOG"
  $global:ProgressPreference = 'SilentlyContinue'
  Set-Location -LiteralPath 'D:\crypto_platform'
  # Вывод программ читаем как UTF-8 (только это окно PowerShell; системные настройки не меняются).
  # Без этого Windows PowerShell 5.1 искажает не-ASCII вывод программ.
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
  function global:Log { process { Write-Output "$_"; LogW "$_" } }
  LogW "ШАГ 0: PowerShell $($PSVersionTable.PSVersion); пользователь $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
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
    # PATH и связанные переменные пользователя/машины + ветки реестра Python и ассоциаций .py.
    # rev7.4: снимок без потерь (тип, длина, байты) и в ОБОИХ представлениях реестра (64 и 32 бит)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($scope in 'User', 'Machine') {
      foreach ($v in 'Path', 'PATHEXT', 'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'PIP_CONFIG_FILE', 'NODE_OPTIONS', 'NODE_PATH') {
        $lines.Add((EnvRawLine $v $scope))
      }
    }
    # rev7.4: HKLM:\SOFTWARE\WOW6432Node\Python больше не читается по этому пути: та же ветка = HKLM:\SOFTWARE\Python
    # в 32-битном представлении (Microsoft: WOW6432Node зарезервирован, читать через KEY_WOW64_32KEY)
    $roots = @('HKCU:\Software\Python', 'HKLM:\SOFTWARE\Python')
    foreach ($h in 'HKCU:\Software\Classes', 'HKLM:\SOFTWARE\Classes') {
      foreach ($c in '.py', '.pyw', '.pyz', '.pyzw', '.pyc', 'Python.File', 'Python.NoConFile', 'Python.ArchiveFile', 'Python.NoConArchiveFile', 'Python.CompiledFile') { $roots += "$h\$c" }
    }
    foreach ($h in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths') {
      foreach ($c in 'python.exe', 'pythonw.exe', 'py.exe', 'node.exe') { $roots += "$h\$c" }
    }
    foreach ($root in $roots) {
      foreach ($view in $REGVIEWS) {
        $t = RegTreeStrict $root $view      # нет ключа = MISSING, любая ошибка или изменение во время чтения = СТОП
        if ($null -eq $t) { $rs = RegSplit $root; $lines.Add("MISSING|$view|" + [FiReg74]::Esc([FiReg74]::RootName($rs[0]) + '\' + $rs[1])); continue }
        foreach ($l in $t) { $lines.Add($l) }
      }
    }
    return ,@($lines | Sort-Object -CaseSensitive)
  }
  function global:Compare-Lines($before, $after, $allowAdded, $allowRemoved, $what) {
    # Разрешены только изменения, подходящие под регулярные выражения $allowAdded / $allowRemoved
    # ($null = никаких). Всё остальное = СТОП.
    # rev7.4: сравнение С УЧЁТОМ регистра (-cnotcontains). В 7.3 было -notcontains: base64 и значения, которые
    # отличаются только регистром букв (например, Path), считались одинаковыми, и такое изменение не замечалось.
    # Строки реестра и переменных окружения (VAL|, ENV|) в лог пишутся и в читаемом виде ([FiReg74]::Preview).
    $before = @($before); $after = @($after)
    $removed = @($before | Where-Object { $after -cnotcontains $_ })
    $added = @($after | Where-Object { $before -cnotcontains $_ })
    foreach ($l in $removed) { "  удалено: $l" | Log; if ("$l" -cmatch '^(VAL|ENV)\|') { "    = $([FiReg74]::Preview($l))" | Log } }
    foreach ($l in $added) { "  добавлено: $l" | Log; if ("$l" -cmatch '^(VAL|ENV)\|') { "    = $([FiReg74]::Preview($l))" | Log } }
    $badA = @($added | Where-Object { -not $allowAdded -or $_ -notmatch $allowAdded })
    $badR = @($removed | Where-Object { -not $allowRemoved -or $_ -notmatch $allowRemoved })
    Need ($badA.Count -eq 0 -and $badR.Count -eq 0) "$what изменилось (см. строки выше)"
  }

  function global:ProductList {
    # Установленные программы: видимые записи «Программы и компоненты» + зарегистрированные MSI-продукты.
    # rev7.4: оба представления реестра (раньше 32-битная половина читалась по пути WOW6432Node), строки с видом,
    # текст экранирован (перевод строки в имени программы не может подделать отдельную строку списка)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($view in $REGVIEWS) {
      foreach ($u in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
        # rev7.4.1: значения как есть, DisplayName строго строкой (другой тип = СТОП, а не "System.Byte[]"),
        # DisplayVersion без потерь (строка или тип+байты). Нет DisplayName или пустое = запись не показывается в
        # «Программах и компонентах» (Microsoft), в список не входит
        $es = RegSubKeysRaw $u @('DisplayName', 'DisplayVersion') $view
        if ($null -ne $es) { foreach ($e in $es) {
          $dn = RegText $e['DisplayName'] 'DisplayName' $e['Name']
          if ($null -ne $dn -and $dn -ne '') {
            try { $dv = [FiReg74]::Lossless($e['DisplayVersion'], 'DisplayVersion', $e['Name']) } catch { throw "СТОП: $($_.Exception.InnerException.Message)" }
            $lines.Add("UNINSTALL|$view|$([FiReg74]::Esc($dn))|$([FiReg74]::Esc("$dv"))")
          }
        } }
      }
      foreach ($pr in 'HKLM:\SOFTWARE\Classes\Installer\Products', 'HKCU:\Software\Microsoft\Installer\Products') {
        $es = RegSubKeysRaw $pr @('ProductName') $view
        if ($null -ne $es) { foreach ($e in $es) { $pn = RegText $e['ProductName'] 'ProductName' $e['Name']; if ($null -ne $pn -and $pn -ne '') { $lines.Add("MSI|$view|$([FiReg74]::Esc($pn))") } } }
      }
    }
    return ,@($lines | Sort-Object -Unique -CaseSensitive)
  }
  $global:PROD_ADD_OK = '^(UNINSTALL|MSI)\|(64|32)\|Python 3\.14\.11 '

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
  function global:Parse-AdvProxy([string]$text) {
    # rev7.4: строгий разбор вывода «netsh winhttp show advproxy». Возвращает Hashtable с полями или бросает
    # «СТОП: ...». Ровно один объект JSON (одна пара { }), каждое имя поля не больше одного раза, только известные
    # поля нужного типа: ProxyIsEnabled/AutoConfigIsEnabled/AutoDetect/PerUserProxySettings = true/false (обязательны),
    # Proxy/ProxyBypass/AutoconfigUrl = строка (необязательны). Незнакомое поле = СТОП (новый способ задать прокси).
    # Текст вне JSON (заголовок, на русской Windows он русский) не проверяется, но в нём не может быть { или }.
    if ("$text".Trim() -eq '') { throw 'СТОП: advproxy: пустой вывод' }
    $i = $text.IndexOf('{'); $j = $text.LastIndexOf('}')
    if ($i -lt 0 -or $j -le $i) { throw "СТОП: advproxy: в выводе нет JSON: $text" }
    if ($text.IndexOf('{', $i + 1) -ge 0 -and $text.IndexOf('{', $i + 1) -lt $j) { throw "СТОП: advproxy: вложенный или второй объект JSON: $text" }
    if ($text.IndexOf('}') -ne $j) { throw "СТОП: advproxy: больше одного объекта JSON: $text" }
    $body = $text.Substring($i, $j - $i + 1)
    $known = @{ 'ProxyIsEnabled' = 'bool'; 'AutoConfigIsEnabled' = 'bool'; 'AutoDetect' = 'bool'; 'PerUserProxySettings' = 'bool'
                'Proxy' = 'string'; 'ProxyBypass' = 'string'; 'AutoconfigUrl' = 'string' }
    $names = @([regex]::Matches($body, '"((?:[^"\\]|\\.)*)"\s*:') | ForEach-Object { $_.Groups[1].Value })
    $seen = @{}
    foreach ($n in $names) {
      if ($seen.ContainsKey($n)) { throw "СТОП: advproxy: поле $n встречается дважды" }
      $seen[$n] = $true
      if (-not ($known.Keys -ccontains $n)) { throw "СТОП: advproxy: незнакомое поле $n (проверить нельзя)" }
    }
    try { $o = $body | ConvertFrom-Json } catch { throw "СТОП: advproxy: JSON не разбирается: $($_.Exception.Message)" }
    if ($o -isnot [System.Management.Automation.PSCustomObject]) { throw 'СТОП: advproxy: JSON не объект' }
    $props = @($o.PSObject.Properties | ForEach-Object { $_.Name })
    if ($props.Count -ne $names.Count) { throw "СТОП: advproxy: поля разобраны неоднозначно ($($props -join ',') / $($names -join ','))" }
    $r = @{}
    foreach ($n in $props) {
      $v = $o.$n
      if ($known[$n] -eq 'bool' -and $v -isnot [bool]) { throw "СТОП: advproxy: поле $n не true/false: $v" }
      if ($known[$n] -eq 'string' -and $v -isnot [string]) { throw "СТОП: advproxy: поле $n не строка: $v" }
      $r[$n] = $v
    }
    foreach ($n in 'ProxyIsEnabled', 'AutoConfigIsEnabled', 'AutoDetect', 'PerUserProxySettings') { if (-not $r.ContainsKey($n)) { throw "СТОП: advproxy: нет обязательного поля $n" } }
    # Адрес прокси/PAC при выключенном флаге: так netsh отвечает на настоящей Windows (проверено на Server 2025:
    # адрес PAC остаётся в блобе Connections после того, как его выключили). WinHTTP его не использует, поэтому
    # это не СТОП, но адрес сохраняется в результате и попадает в лог шага («сохранён, выключен»).
    return $r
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
    # rev7.4: каждый ключ в обоих представлениях реестра (64 и 32 бит; 32-битная половина HKLM\SOFTWARE раньше
    # читалась по пути WOW6432Node). Ключи политик Windows не делит, они читаются дважды одинаково.
    $px = New-Object System.Collections.Generic.List[string]
    $wpad = New-Object System.Collections.Generic.List[string]
    $nRead = 0
    foreach ($view in $REGVIEWS) {
      foreach ($r in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings',
                     'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') {
        $rv = "$r ($view-бит)"
        $v = RegValuesStrict $r @('ProxyEnable', 'ProxyServer', 'AutoConfigURL', 'AutoDetect') $view
        if ($null -ne $v) {
          $nRead++
          foreach ($n in 'ProxyEnable', 'AutoDetect') {
            # включено = значение есть и не 0 (DWORD; если вдруг двоичное, хоть один ненулевой байт)
            $x = $v[$n]
            $on = if ($x -is [byte[]]) { @($x | Where-Object { $_ -ne 0 }).Count -gt 0 } else { "$x" -ne '' -and "$x" -ne '0' }
            if ($on -and $n -eq 'ProxyEnable') { $px.Add("$rv ProxyEnable=$x ProxyServer=$($v['ProxyServer'])") }
            if ($on -and $n -eq 'AutoDetect') { $wpad.Add("$rv AutoDetect=$x") }
          }
          if ("$($v['AutoConfigURL'])" -ne '') { $px.Add("$rv AutoConfigURL=$($v['AutoConfigURL'])") }
        }
        # Настройки подключений: DefaultConnectionSettings, SavedLegacySettings, подключения VPN/модема (флаги в байте 8:
        # 0x02 прокси, 0x04 адрес PAC, 0x08 автообнаружение) и WinHttpSettings (байт 8: 1 = напрямую)
        $cv = RegValuesStrict "$r\Connections" @() $view
        if ($null -ne $cv) {
          $nRead++
          foreach ($n in @($cv.Keys)) {
            $b = $cv[$n]
            if ($b -isnot [byte[]] -or $b.Length -lt 12) { $px.Add("$rv\Connections [$n]: формат не распознан (проверить нельзя)"); continue }
            if ($n -eq 'WinHttpSettings') { if ($b[8] -ne 1 -or $b[9] -ne 0 -or $b[10] -ne 0 -or $b[11] -ne 0) { $px.Add("WinHTTP: $rv\Connections [WinHttpSettings] флаги $($b[8]) (1 = напрямую)") } ; continue }
            if ($b[8] -band 0x02) { $px.Add("$rv\Connections [$n]: включён прокси-сервер") }
            if ($b[8] -band 0x04) { $px.Add("$rv\Connections [$n]: включён адрес автонастройки (PAC)") }
            if ($b[8] -band 0x08) { $wpad.Add("$rv\Connections [$n]") }
          }
        }
      }
    }
    # rev7.3: те же настройки ещё двумя независимыми путями (на VM проверено, где их хранит netsh winhttp set advproxy).
    # (а) API WinHTTP с кодом ошибки. rev7.4 по документации Microsoft:
    #   - WinHttpGetIEProxyConfigForCurrentUser: ERROR_FILE_NOT_FOUND (2) = «настроек прокси нет» (это не ошибка,
    #     пишется в лог); любой другой код = СТОП;
    #   - WinHttpGetDefaultProxyConfiguration возвращает только WINHTTP_ACCESS_TYPE_NO_PROXY (1) или NAMED_PROXY (3).
    #     Напрямую = ровно тип 1 и пустой адрес прокси. Тип 3 = прокси; тип 1 с адресом = противоречие; любой другой
    #     тип (0 DEFAULT_PROXY, 4 AUTOMATIC_PROXY, неизвестный) = «не понят» = СТОП;
    #   - строки освобождаются GlobalFree всегда (и при ошибке), код GlobalFree проверяется (класс FiReg74).
    $wu = $null; $wd = $null
    try {
      $wu = [FiReg74]::WinHttpUser()
      if ($wu[0] -eq 'none') { '  WinHTTP API, настройки пользователя: нет (ERROR_FILE_NOT_FOUND, по документации это «настроек нет»)' | Log }
      elseif ($wu[0] -ne 'ok') { $px.Add("WinHTTP API, настройки пользователя: неизвестный ответ $($wu[0])") }
      else {
        if ($wu[3] -ne '') { $px.Add("WinHTTP API, настройки пользователя: прокси $($wu[3])") }
        if ($wu[2] -ne '') { $px.Add("WinHTTP API, настройки пользователя: адрес PAC $($wu[2])") }
        if ($wu[1] -eq '1') { $wpad.Add('WinHTTP API: автообнаружение') }
      }
      $wd = [FiReg74]::WinHttpDefault()
      if ($wd[0] -eq '3') { $px.Add("WinHTTP API, прокси по умолчанию: тип 3 (NAMED_PROXY) $($wd[1])") }
      elseif ($wd[0] -ne '1') { $px.Add("WinHTTP API, прокси по умолчанию: тип доступа $($wd[0]) не понят (ожидается 1 = напрямую или 3 = прокси)") }
      elseif ($wd[1] -ne '') { $px.Add("WinHTTP API, прокси по умолчанию: тип 1 (напрямую), но задан адрес прокси $($wd[1])") }
    } catch { $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }; $px.Add("WinHTTP API: проверить не удалось: $($x.Message)") }
    # (б) netsh winhttp show advproxy (как советует Microsoft). Сам по себе он НЕ fail-closed (на VM при закрытом
    # Internet Settings он всё равно отвечал кодом 0), поэтому только дополняет проверки выше. rev7.4: разбор строгий
    # (Parse-AdvProxy): код не 0, нет JSON, лишнее/повторное/незнакомое поле, неверный тип = СТОП «проверить нельзя».
    $aj = $null
    try {
      $aj = Parse-AdvProxy (@(RunOut $NETSHEXE winhttp show advproxy) -join "`n")
      $sc = if ($aj['PerUserProxySettings']) { 'пользователь' } else { 'машина' }
      if ($aj['ProxyIsEnabled']) { $px.Add("advproxy (${sc}): включён прокси $($aj['Proxy'])") }
      if ($aj['AutoConfigIsEnabled']) { $px.Add("advproxy (${sc}): включён PAC $($aj['AutoconfigUrl'])") }
      if ($aj['AutoDetect']) { $wpad.Add('advproxy: автообнаружение') }
      if (-not $aj['ProxyIsEnabled'] -and "$($aj['Proxy'])" -ne '') { "  advproxy: адрес прокси $($aj['Proxy']) сохранён, выключен (ProxyIsEnabled=false, не используется)" | Log }
      if (-not $aj['AutoConfigIsEnabled'] -and "$($aj['AutoconfigUrl'])" -ne '') { "  advproxy: адрес PAC $($aj['AutoconfigUrl']) сохранён, выключен (AutoConfigIsEnabled=false, не используется)" | Log }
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
    # В лог и то, что ответили API WinHTTP и advproxy (доказательство, что источники прочитаны)
    "  прокси: прочитано ключей $nRead (64 и 32 бит), прокси нет; WinHTTP API: пользователь $($wu[0]) автообнаружение $($wu[1]), исключения '$($wu[4])'; по умолчанию тип доступа $($wd[0]), исключения '$($wd[2])'; advproxy: ProxyIsEnabled $($aj['ProxyIsEnabled']), AutoConfigIsEnabled $($aj['AutoConfigIsEnabled']), AutoDetect $($aj['AutoDetect']), PerUserProxySettings $($aj['PerUserProxySettings']); автообнаружение WPAD: $(if ($wpad.Count) { 'включено (' + ($wpad -join '; ') + '; итог .NET: напрямую)' } else { 'выключено' })" | Log
  }
  # rev7.4: корни цепочек подписи (SHA-1 отпечатки сертификатов корневых ЦС). Проверено: node.exe 24.24.0 и
  # python.exe 3.14.11 (официальный пакет NuGet python 3.14.11, тот же SHA-256 fc50e7da…, что у установщика) подписаны
  # через Microsoft Trusted Signing: подписант -> Microsoft ID Verified CS EOC CA 03/04 -> Microsoft ID Verified Code
  # Signing PCA 2021 -> Microsoft Identity Verification Root Certificate Authority 2020 (F40042E2…BFA2, корень вложен в
  # подпись). DigiCert Trusted Root G4 (DDFB16CD…05E4) сверен с набором корней Mozilla/Ubuntu: им подписаны прежние
  # выпуски PSF (Python 3.12.10 и лаунчер py). Microsoft Root Certificate Authority 2010 (3B1EFD3A…5BD5) = корень
  # каталожных подписей Windows (netsh.exe); его отпечаток подтверждается только прогоном на Windows (см. отчёт 7.4).
  $global:ROOT_MSIDV2020 = 'F40042E2E5F7E8EF8189FED15519AECE42C3BFA2'
  $global:ROOT_DIGICERTG4 = 'DDFB16CD4931C973A2037D3FC83A4D7D775D05E4'
  $global:ROOT_MS2010 = '3B1EFD3A66EA28B16697394703A72CA340A05BD5'
  $global:ROOTS_PSF = @($ROOT_MSIDV2020, $ROOT_DIGICERTG4)
  $global:ROOTS_OPENJS = @($ROOT_MSIDV2020)
  $global:ROOTS_WINDOWS = @($ROOT_MS2010)
  $global:ROOTS_TSA = @($ROOT_MSIDV2020, $ROOT_MS2010, $ROOT_DIGICERTG4)
  function global:ChainStrict($cert, [string[]]$roots, [bool]$allowExpired, [string]$what) {
    # Цепочка сертификата по хранилищу Windows: строится без ошибок (кроме истёкшего срока, если подпись имеет
    # метку времени: короткоживущие сертификаты Trusted Signing действуют 3 дня, подпись остаётся верной),
    # корень = один из разрешённых. Отзыв не проверяется (нет сети = не повод для ложного СТОП; WinVerifyTrust
    # уже дал Status Valid). Возвращает строку цепочки для журнала.
    $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $ch.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    if ($allowExpired) { $ch.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreNotTimeValid }
    $ok = $ch.Build($cert)
    $st = @($ch.ChainStatus | Where-Object { $_.Status -ne 'NoError' -and -not ($allowExpired -and $_.Status -eq 'NotTimeValid') })
    Need ($ok -and $st.Count -eq 0) "${what}: цепочка сертификата не строится: $(@($ch.ChainStatus | ForEach-Object { "$($_.Status) $($_.StatusInformation)".Trim() }) -join '; ')"
    $els = @($ch.ChainElements | ForEach-Object { $_.Certificate })
    Need ($els.Count -ge 2) "${what}: в цепочке $($els.Count) сертификат(ов)"
    $root = $els[$els.Count - 1]
    Need ($root.Subject -ceq $root.Issuer) "${what}: последний сертификат цепочки не корневой: $($root.Subject)"
    Need ($roots -ccontains $root.Thumbprint.ToUpperInvariant()) "${what}: корень цепочки $($root.Subject) ($($root.Thumbprint)) не из разрешённых: $($roots -join ', ')"
    return (@($els | ForEach-Object { "$($_.Subject -replace ',.*$', '') [$($_.Thumbprint)]" }) -join ' <- ')
  }
  function global:Assert-Signed($path, $subjectRe, $what, [string[]]$roots, [string]$kind = 'Authenticode') {
    # rev7.4: кроме Status Valid и имени подписанта: тип подписи (Authenticode = в самом файле, Catalog = каталог
    # Windows), цепочка подписанта до разрешённого корня, цепочка метки времени до разрешённого корня. Нет метки
    # времени = сертификат подписанта должен действовать сейчас. Возвращает ровно одну строку: SHA-256 файла.
    Need ($null -ne $roots -and @($roots).Count -gt 0) "${what}: не задан список разрешённых корней"
    $s = Get-AuthenticodeSignature -LiteralPath $path
    Need ($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match $subjectRe) "$what ${path}: подпись $($s.Status) $($s.StatusMessage), $($s.SignerCertificate.Subject)"
    Need ("$($s.SignatureType)" -ceq $kind) "$what ${path}: тип подписи $($s.SignatureType), ожидается $kind"
    $ts = $s.TimeStamperCertificate
    # Срок действия сертификата подписанта не проверяется, если есть метка времени (её цепочка проверяется ниже)
    # или подпись каталожная (файлы Windows: Status Valid даёт сама Windows по каталогу; сертификаты сборки Windows
    # действуют около года, а файлы остаются верными годами). Цепочка и корень проверяются всегда.
    $sc = ChainStrict $s.SignerCertificate $roots (($null -ne $ts) -or ($kind -ceq 'Catalog')) "$what (подписант)"
    $tc = 'нет'
    # Сертификат службы меток времени должен был действовать в момент подписи (это уже проверила Windows: Status
    # Valid), а не сейчас: у Python 3.12.10 (апрель 2025) он истёк, подпись остаётся верной. Цепочка и корень проверяются.
    if ($null -ne $ts) { $tc = ChainStrict $ts $ROOTS_TSA $true "$what (метка времени)" }
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower()
    # строка только на экран и в лог (не в вывод функции): функция возвращает ровно одну строку, хеш
    $line = "  ${what}: $path | подпись Valid $kind | цепочка $sc | метка времени $tc | SHA-256 $h"
    Write-Host $line; LogW $line
    return $h
  }
  function global:CertState {
    # rev7.4: снимок хранилищ сертификатов (корневые, промежуточные, доверенные издатели, запрещённые) текущего
    # пользователя и машины: строка на сертификат CERT|расположение|хранилище|SHA-1|SHA-256 содержимого|субъект.
    # Хранилища нет = CERTSTORE|...|MISSING; любая другая ошибка открытия = СТОП. Только чтение (ReadOnly, OpenExistingOnly).
    $lines = New-Object System.Collections.Generic.List[string]
    $sha = [System.Security.Cryptography.SHA256]::Create()
    foreach ($loc in 'CurrentUser', 'LocalMachine') {
      foreach ($name in 'Root', 'AuthRoot', 'CA', 'TrustedPublisher', 'TrustedPeople', 'Disallowed') {
        $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($name, $loc)
        try { $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly') }
        catch {
          $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }
          if ($x.HResult -eq -2147024894) { $lines.Add("CERTSTORE|$loc|$name|MISSING"); continue }   # 0x80070002
          throw "СТОП: хранилище сертификатов $loc\$name не открывается: $($x.Message) (0x$('{0:X8}' -f $x.HResult))"
        }
        try {
          foreach ($c in $st.Certificates) {
            $d = -join @($sha.ComputeHash($c.RawData) | ForEach-Object { $_.ToString('x2') })
            $lines.Add("CERT|$loc|$name|$($c.Thumbprint.ToUpperInvariant())|$d|$([FiReg74]::Esc($c.Subject))")
          }
        } finally { $st.Close() }
      }
    }
    return ,@($lines | Sort-Object -CaseSensitive)
  }
  # Все команды, которыми пользуются шаги 0–7 (полноту списка проверяет тест по разбору всех блоков)
  $global:OWNCMDS = @('LogW', 'Log', 'Invoke-Checked', 'Run', 'RunOut', 'RunOne', 'Need', 'Ok', 'RegState', 'Compare-Lines',
    'ProductList', 'Clear-ToolEnv', 'Assert-NetEnv', 'Assert-Signed', 'Assert-Commands', 'Assert-NodeNpm', 'Assert-NpmByName',
    'NpmRun', 'NpmOut', 'NpmOne', 'NpmPrefix', 'Find-Python314', 'RegSubKeysStrict', 'RegValuesStrict', 'PathStrict', 'DirStrict', 'ListStrict',
    'RegTreeStrict', 'EnvRegStrict', 'RegSplit', 'RegNames', 'RegFail', 'EnvRawLine', 'Parse-AdvProxy', 'ChainStrict', 'CertState',
    'RegSubKeysRaw', 'RegText', 'Py314Texts', 'Lock-Inputs', 'Assert-Inputs', 'Unlock-Inputs', 'VL')   # rev7.4.1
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
    VL npm-self $NPMDIR "--expect=$NPMSELF"     # rev7.4.1: verify_locks.py только после Assert-Inputs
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
  # ---- rev7.3: реестр читается ТОЛЬКО через Win32 API (RegOpenKeyEx, RegEnumKeyEx, RegEnumValue; байты значений с rev7.4 через NtQueryValueKey)
  # с проверкой кода КАЖДОЙ операции. .NET (RegistryKey.OpenSubKey/GetValue) не используется: на VM проверено, что
  # OpenSubKey на ошибке 1018 (ключ удалён) возвращает $null, как будто ключа нет, а GetValue на любой ошибке молча
  # возвращает «значения нет». «Ключа нет» = только коды 2 и 3; «значения нет» = только код 2; конец списка = только
  # код 259; всё остальное (5, 1018, 1009/1015/1016, 87, неизвестные коды) = СТОП с номером кода.
  # ---- rev7.4 (класс FiReg74 вместо FiReg73):
  #  * Представление реестра задаётся ЯВНО при каждом открытии: 64 = KEY_WOW64_64KEY (0x0100), 32 = KEY_WOW64_32KEY
  #    (0x0200), тот же флаг и для подключей. Пути с WOW6432Node запрещены (Microsoft: ключ зарезервирован, обе
  #    половины читаются двумя проходами с разными флагами). Ветки, которые Windows разделяет на 32/64, читаются в обоих.
  #  * Код RegCloseKey проверяется; если ключ закрывается из-за другой ошибки, её текст сохраняется в сообщении.
  #  * Буфер значения ровно по размеру; значение выросло между вызовами = читается заново (до 5 раз), потом СТОП.
  #    Строки нечётной длины или с нулём внутри, DWORD не 4 байта, QWORD не 8 = СТОП (раньше лишний байт отбрасывался).
  #  * Снимки «до/после» без потерь: тип числом, длина и сами байты (base64), имена с экранированием (%XXXX).
  #  * Изменение во время чтения: у каждого ключа RegQueryInfoKey до и после (время записи, число подключей и
  #    значений), в конце снимка все ключи проверяются ещё раз. Любое расхождение = СТОП «изменился во время чтения».
  # Тот же класс читает настройки прокси WinHTTP через API (для Assert-NetEnv). Компилирует его сам Windows
  # PowerShell (Add-Type, без загрузок); если такой тип в окне уже есть с другим текстом, Add-Type остановится ошибкой.
  Add-Type -TypeDefinition @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public class FiRegError : Exception {
  public readonly int Code;
  public FiRegError(int code, string message) : base(message) { Code = code; }
}
public sealed class FiRegRaw {
  public readonly int Type; public readonly byte[] Data;
  public FiRegRaw(int type, byte[] data) { Type = type; Data = data; }
}
public static class FiReg74 {
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegOpenKeyExW(IntPtr hKey, string subKey, int options, int sam, out IntPtr result);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr hKey);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegEnumKeyExW(IntPtr hKey, int index, StringBuilder name, ref int nameLen, IntPtr reserved, IntPtr cls, IntPtr clsLen, IntPtr lastWrite);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegEnumValueW(IntPtr hKey, int index, StringBuilder name, ref int nameLen, IntPtr reserved, IntPtr type, IntPtr data, IntPtr dataLen);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegQueryInfoKeyW(IntPtr hKey, IntPtr cls, IntPtr clsLen, IntPtr reserved, out int subKeys, out int maxSubKeyLen, out int maxClassLen, out int values, out int maxValueNameLen, out int maxValueLen, out int secDescLen, out long lastWrite);
  [StructLayout(LayoutKind.Sequential)] struct WINHTTP_PROXY_INFO { public int dwAccessType; public IntPtr lpszProxy; public IntPtr lpszProxyBypass; }
  [StructLayout(LayoutKind.Sequential)] struct WINHTTP_CURRENT_USER_IE_PROXY_CONFIG { public bool fAutoDetect; public IntPtr lpszAutoConfigUrl; public IntPtr lpszProxy; public IntPtr lpszProxyBypass; }
  [DllImport("winhttp.dll", SetLastError = true)] static extern bool WinHttpGetDefaultProxyConfiguration(ref WINHTTP_PROXY_INFO info);
  [DllImport("winhttp.dll", SetLastError = true)] static extern bool WinHttpGetIEProxyConfigForCurrentUser(ref WINHTTP_CURRENT_USER_IE_PROXY_CONFIG config);
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GlobalFree(IntPtr mem);
  // rev7.4: байты значения читаются через NtQueryValueKey (KeyValuePartialInformation) ровно так, как они хранятся.
  // У функций Reg*Value* есть обработка завершающих нулей строк (на Server 2025 RegSetValueExW дописал к REG_SZ без
  // нуля два байта 0), а снимок должен видеть хранимые байты без какой-либо обработки.
  [StructLayout(LayoutKind.Sequential)] struct UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
  [DllImport("ntdll.dll")] static extern int NtQueryValueKey(IntPtr key, ref UNICODE_STRING name, int infoClass, byte[] info, int length, out int resultLength);
  [DllImport("ntdll.dll")] static extern int RtlNtStatusToDosError(int status);
  const int KEY_READ = 0x20019, KEY_WOW64_64KEY = 0x0100, KEY_WOW64_32KEY = 0x0200;
  const int ERROR_FILE_NOT_FOUND = 2, ERROR_PATH_NOT_FOUND = 3, ERROR_INVALID_DATA = 13, ERROR_MORE_DATA = 234, ERROR_NO_MORE_ITEMS = 259;
  public const int CHANGED = -2;   // ключ или значение изменились во время чтения (не код Windows)
  static string Text(int code) { return code < 0 ? "не код Windows" : new System.ComponentModel.Win32Exception(code).Message; }
  static FiRegError Err(string what, string where, int code) { return new FiRegError(code, what + " " + where + ": код " + code + " (" + Text(code) + ")"); }
  static FiRegError Changed(string what, string where) { return new FiRegError(CHANGED, where + ": " + what + " во время чтения (проверить нельзя)"); }
  // rev7.4.1: время записи ключа, которое отдаёт RegQueryInfoKey, НЕ меняется при правках в пределах ~1-2 мс
  // (измерено на Windows Server 2025, diag741b: из 400 пар «запись, штамп, запись, штамп» без паузы время не
  // изменилось в 399). Поэтому штамп (время записи + число подключей и значений) ловит добавление и удаление, но не
  // правку значения. Каждое прочитанное значение читается ещё раз на том же дескрипторе и сравнивается по типу и
  // байтам; списки имён перечисляются ещё раз и сравниваются. Предел: правка и возврат прежних байтов между двумя
  // чтениями (A-B-A) не видны никаким чтением; правка ДО первого чтения = состояние на момент чтения, не смесь.
  public static bool SameRaw(FiRegRaw a, FiRegRaw b) {
    if (a == null || b == null) return a == null && b == null;
    if (a.Type != b.Type || a.Data.Length != b.Data.Length) return false;
    for (int i = 0; i < a.Data.Length; i++) if (a.Data[i] != b.Data[i]) return false;
    return true;
  }
  static bool SameNames(string[] a, string[] b) {
    if (a.Length != b.Length) return false;
    for (int i = 0; i < a.Length; i++) if (!String.Equals(a[i], b[i], StringComparison.Ordinal)) return false;
    return true;
  }
  // Повторное чтение тех же значений на том же дескрипторе: любое отличие типа или байтов = исключение
  static void Recheck(IntPtr h, string[] names, FiRegRaw[] first, string where, string when) {
    for (int i = 0; i < names.Length; i++) {
      FiRegRaw r2 = Raw(h, names[i], where);
      if (!SameRaw(first[i], r2)) throw Changed("значение [" + names[i] + "] изменилось " + when + " (" + Show(first[i]) + " -> " + Show(r2) + ")", where);
    }
  }
  static string Show(FiRegRaw r) { return r == null ? "нет значения" : "тип " + r.Type + ", " + r.Data.Length + " байт"; }
  // Представление реестра: 64 = KEY_WOW64_64KEY, 32 = KEY_WOW64_32KEY. Другого нет: без явного флага процесс
  // видел бы своё представление по умолчанию, и 32-битный PowerShell прочитал бы не то, что 64-битный.
  public static int Sam(int view) {
    if (view == 64) return KEY_READ | KEY_WOW64_64KEY;
    if (view == 32) return KEY_READ | KEY_WOW64_32KEY;
    throw new FiRegError(-1, "неизвестное представление реестра " + view);
  }
  static IntPtr Root(string root) {
    if (root == "HKCU") return new IntPtr(unchecked((int)0x80000001));
    if (root == "HKLM") return new IntPtr(unchecked((int)0x80000002));
    throw new FiRegError(-1, "неизвестный раздел реестра " + root);
  }
  public static string RootName(string root) {
    if (root == "HKCU") return "HKEY_CURRENT_USER";
    if (root == "HKLM") return "HKEY_LOCAL_MACHINE";
    throw new FiRegError(-1, "неизвестный раздел реестра " + root);
  }
  // Путь не должен сам указывать на WOW6432Node: представление выбирается только флагом (Microsoft: ключ зарезервирован)
  static void CheckSub(string sub) {
    if (sub == null || sub.Length == 0) throw new FiRegError(-1, "пустой путь реестра");
    foreach (string part in sub.Split('\\'))
      if (part.Length == 0 || String.Equals(part, "WOW6432Node", StringComparison.OrdinalIgnoreCase) || String.Equals(part, "WowAA32Node", StringComparison.OrdinalIgnoreCase))
        throw new FiRegError(-1, "недопустимый путь реестра " + sub + " (пустая часть или WOW6432Node; представление задаётся флагом 32/64)");
  }
  // Открыть ключ. IntPtr.Zero = ключа нет: ТОЛЬКО коды 2 и 3. Любой другой код = исключение.
  public static IntPtr Open(string root, string sub, int view) {
    CheckSub(sub);
    IntPtr h; int c = RegOpenKeyExW(Root(root), sub, 0, Sam(view), out h);
    if (c == 0) return h;
    if (c == ERROR_FILE_NOT_FOUND || c == ERROR_PATH_NOT_FOUND) return IntPtr.Zero;
    throw Err("открытие ключа (" + view + "-бит)", RootName(root) + "\\" + sub, c);
  }
  // Подключ, который только что вернуло перечисление: любой код, кроме 0, = исключение (2 = исчез во время чтения).
  // Тот же флаг представления, что у родителя (Microsoft: все дочерние операции с тем же флагом).
  public static IntPtr OpenChild(IntPtr parent, string name, string where, int view) {
    IntPtr h; int c = RegOpenKeyExW(parent, name, 0, Sam(view), out h);
    if (c == 0) return h;
    if (c == ERROR_FILE_NOT_FOUND) throw Changed("подключ [" + name + "] исчез", where);
    throw Err("открытие подключа (" + view + "-бит)", where + "\\" + name, c);
  }
  // Закрыть ключ с проверкой кода. prior = исключение, из-за которого закрываем (его текст не теряется).
  public static void Close(IntPtr h, string where, Exception prior) {
    if (h == IntPtr.Zero) return;
    int c = RegCloseKey(h);
    if (c == 0) return;
    if (prior == null) throw Err("закрытие ключа", where, c);
    throw new FiRegError(c, prior.Message + "; кроме того, закрытие ключа " + where + ": код " + c + " (" + Text(c) + ")");
  }
  public static void Close(IntPtr h, string where) { Close(h, where, null); }
  // Число подключей, число значений и время последней записи ключа (RegQueryInfoKey)
  public static long Stamp(IntPtr h, string where, out int subKeys, out int values) {
    int msk, mcl, mvn, mvl, sd; long lw;
    int c = RegQueryInfoKeyW(h, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out subKeys, out msk, out mcl, out values, out mvn, out mvl, out sd, out lw);
    if (c != 0) throw Err("RegQueryInfoKey", where, c);
    return lw;
  }
  // Имена подключей: конец только по коду 259. Буфер 256 знаков = предел имени ключа 255 + 0;
  // ERROR_MORE_DATA (имя длиннее) или любой другой код = исключение.
  public static string[] SubKeyNames(IntPtr h, string where) {
    List<string> r = new List<string>();
    for (int i = 0; ; i++) {
      StringBuilder sb = new StringBuilder(256); int n = 256;
      int c = RegEnumKeyExW(h, i, sb, ref n, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
      if (c == ERROR_NO_MORE_ITEMS) break;
      if (c != 0) throw Err("перечисление подключей", where, c);
      if (n < 0 || n > 255) throw Err("перечисление подключей: длина имени " + n, where, ERROR_INVALID_DATA);
      r.Add(sb.ToString(0, n));
    }
    return r.ToArray();
  }
  // Имена значений: буфер 16384 = предел имени значения 16383 + 0. Так же строго.
  public static string[] ValueNames(IntPtr h, string where) {
    List<string> r = new List<string>();
    for (int i = 0; ; i++) {
      StringBuilder sb = new StringBuilder(16384); int n = 16384;
      int c = RegEnumValueW(h, i, sb, ref n, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
      if (c == ERROR_NO_MORE_ITEMS) break;
      if (c != 0) throw Err("перечисление значений", where, c);
      if (n < 0 || n > 16383) throw Err("перечисление значений: длина имени " + n, where, ERROR_INVALID_DATA);
      r.Add(sb.ToString(0, n));
    }
    return r.ToArray();
  }
  // Сырое значение: тип и ровно те байты, что лежат в реестре. null = значения нет (ТОЛЬКО код 2).
  // Буфер ровно по размеру; значение выросло между вызовами (234) = прочитать ещё раз, до 5 раз, потом СТОП.
  public static FiRegRaw Raw(IntPtr h, string name, string where) {
    const int STATUS_BUFFER_OVERFLOW = unchecked((int)0x80000005), STATUS_BUFFER_TOO_SMALL = unchecked((int)0xC0000023), STATUS_OBJECT_NAME_NOT_FOUND = unchecked((int)0xC0000034);
    if (name == null) name = "";
    if (name.Length > 16383) throw Err("имя значения длиннее 16383 знаков", where, ERROR_INVALID_DATA);
    UNICODE_STRING us = new UNICODE_STRING();
    us.Length = (ushort)(name.Length * 2); us.MaximumLength = (ushort)(name.Length * 2 + 2);
    us.Buffer = Marshal.StringToHGlobalUni(name);
    try {
      for (int attempt = 0; attempt < 5; attempt++) {
        int need;
        int st = NtQueryValueKey(h, ref us, 2, null, 0, out need);
        if (st == STATUS_OBJECT_NAME_NOT_FOUND) return null;
        if (st != STATUS_BUFFER_TOO_SMALL && st != STATUS_BUFFER_OVERFLOW) throw Err("чтение размера значения [" + name + "] (NTSTATUS 0x" + st.ToString("X8") + ")", where, RtlNtStatusToDosError(st));
        if (need < 12) throw Err("значение [" + name + "]: размер ответа " + need, where, ERROR_INVALID_DATA);
        byte[] buf = new byte[need]; int got;
        st = NtQueryValueKey(h, ref us, 2, buf, need, out got);
        if (st == STATUS_BUFFER_TOO_SMALL || st == STATUS_BUFFER_OVERFLOW) continue;
        if (st == STATUS_OBJECT_NAME_NOT_FOUND) throw Changed("значение [" + name + "] исчезло", where);
        if (st != 0) throw Err("чтение значения [" + name + "] (NTSTATUS 0x" + st.ToString("X8") + ")", where, RtlNtStatusToDosError(st));
        int type = BitConverter.ToInt32(buf, 4), len = BitConverter.ToInt32(buf, 8);
        if (got > need || len < 0 || 12 + (long)len > got) throw Err("значение [" + name + "]: длина " + len + " при ответе " + got + " байт", where, ERROR_INVALID_DATA);
        byte[] d = new byte[len]; Array.Copy(buf, 12, d, 0, len); return new FiRegRaw(type, d);
      }
      throw Changed("размер значения [" + name + "] всё время меняется", where);
    } finally { Marshal.FreeHGlobal(us.Buffer); }
  }
  // Значение для логики проверок (строго). Строки: нечётная длина или 0 внутри строки = исключение;
  // завершающие нули отбрасываются. DWORD ровно 4 байта, QWORD ровно 8. Прочие типы = байты как есть.
  public static object Decode(FiRegRaw r, string name, string where) {
    byte[] d = r.Data; int n = d.Length;
    switch (r.Type) {
      case 1: case 2: {
        if (n % 2 != 0) throw Err("строка нечётной длины " + n + " байт, значение [" + name + "]", where, ERROR_INVALID_DATA);
        string t = Encoding.Unicode.GetString(d, 0, n);
        int e = t.Length; while (e > 0 && t[e - 1] == '\0') e--;
        if (t.IndexOf('\0') >= 0 && t.IndexOf('\0') < e) throw Err("строка с нулевым символом внутри, значение [" + name + "]", where, ERROR_INVALID_DATA);
        return t.Substring(0, e);
      }
      case 7:
        if (n % 2 != 0) throw Err("REG_MULTI_SZ нечётной длины " + n + " байт, значение [" + name + "]", where, ERROR_INVALID_DATA);
        return Multi(Encoding.Unicode.GetString(d, 0, n));
      case 4: if (n != 4) throw Err("REG_DWORD длиной " + n + " байт, значение [" + name + "]", where, ERROR_INVALID_DATA); return BitConverter.ToInt32(d, 0);
      case 5: if (n != 4) throw Err("REG_DWORD_BIG_ENDIAN длиной " + n + " байт, значение [" + name + "]", where, ERROR_INVALID_DATA); return (d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3];
      case 11: if (n != 8) throw Err("REG_QWORD длиной " + n + " байт, значение [" + name + "]", where, ERROR_INVALID_DATA); return BitConverter.ToInt64(d, 0);
      default: { byte[] b = new byte[n]; Array.Copy(d, b, n); return b; }
    }
  }
  public static object Value(IntPtr h, string name, string where) {
    FiRegRaw r = Raw(h, name, where);
    return r == null ? null : Decode(r, name, where);
  }
  // REG_MULTI_SZ: как .NET RegistryKey.GetValue (пустые строки в середине сохраняются, завершающий 0 нет)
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
  // Экранирование для строк снимка: %, |, управляющие знаки и половинки суррогатных пар -> %XXXX.
  // Обратимо и однозначно (разделитель полей | внутри имён не встречается).
  public static string Esc(string s) {
    StringBuilder b = new StringBuilder(s.Length);
    foreach (char ch in s) {
      if (ch == '%' || ch == '|' || ch < (char)0x20 || ch == (char)0x7F || (ch >= (char)0xD800 && ch <= (char)0xDFFF)) b.Append('%').Append(((int)ch).ToString("X4"));
      else b.Append(ch);
    }
    return b.ToString();
  }
  public static string Unesc(string s) {
    StringBuilder b = new StringBuilder(s.Length);
    for (int i = 0; i < s.Length; i++) {
      if (s[i] != '%') { b.Append(s[i]); continue; }
      if (i + 4 >= s.Length) throw new FiRegError(-1, "испорченная строка снимка: " + s);
      string hx = s.Substring(i + 1, 4);
      foreach (char q in hx) if (Uri.IsHexDigit(q) == false || Char.IsLower(q)) throw new FiRegError(-1, "испорченная строка снимка: " + s);
      b.Append((char)Convert.ToInt32(hx, 16)); i += 4;
    }
    return b.ToString();
  }
  // Снимок ветки без потерь. Строки:
  //   KEY|<вид>|<путь>
  //   VAL|<вид>|<путь>|<имя>|<тип числом>|<длина в байтах>|<байты base64>
  // null = ключа нет. Каждый ключ: RegQueryInfoKey до и после чтения (время записи, число подключей и значений
  // совпадают с прочитанным). rev7.4.1: дескриптор каждого прочитанного ключа остаётся открытым до конца обхода,
  // и второй проход проверяет ТОТ ЖЕ дескриптор (в 7.4 ключ открывался заново по пути: удалённый и заново созданный
  // ключ был бы другим объектом). Ключ, удалённый после чтения, на своём дескрипторе даёт код 1018 = СТОП.
  public static string[] Tree(string root, string sub, int view) {
    string pre = RootName(root); Sam(view); CheckSub(sub);
    List<string> outp = new List<string>();
    List<IntPtr> seenH = new List<IntPtr>(); List<string> seenFull = new List<string>();
    List<long> seenStamp = new List<long>(); List<int> seenSk = new List<int>(); List<int> seenVc = new List<int>();
    List<string[]> seenVn = new List<string[]>(); List<FiRegRaw[]> seenRaw = new List<FiRegRaw[]>(); List<string[]> seenKn = new List<string[]>();
    Stack<string> todo = new Stack<string>(); todo.Push(sub);
    bool first = true; Exception prim = null;
    try {
      while (todo.Count > 0) {
        string s = todo.Pop(); string full = pre + "\\" + s;
        IntPtr h = Open(root, s, view);
        if (h == IntPtr.Zero) { if (first) return null; throw Changed("подключ исчез", full); }
        first = false;
        seenH.Add(h); seenFull.Add(full);   // закрывается в finally вместе с остальными
        int sk1, vc1, sk2, vc2;
        long t1 = Stamp(h, full, out sk1, out vc1);
        /*HOOK:Tree.stamped:full*/
        outp.Add("KEY|" + view + "|" + Esc(full));
        string[] vn = ValueNames(h, full);
        FiRegRaw[] vr = new FiRegRaw[vn.Length];
        for (int j = 0; j < vn.Length; j++) {
          string n = vn[j];
          FiRegRaw r = Raw(h, n, full);
          if (r == null) throw Changed("значение [" + n + "] исчезло", full);
          vr[j] = r;
          outp.Add("VAL|" + view + "|" + Esc(full) + "|" + Esc(n) + "|" + r.Type + "|" + r.Data.Length + "|" + Convert.ToBase64String(r.Data));
        }
        string[] kn = SubKeyNames(h, full);
        /*HOOK:Tree.read:full*/
        Recheck(h, vn, vr, full, "во время обхода ключа");
        if (!SameNames(vn, ValueNames(h, full)) || !SameNames(kn, SubKeyNames(h, full))) throw Changed("список имён значений или подключей изменился", full);
        long t2 = Stamp(h, full, out sk2, out vc2);
        if (t1 != t2 || sk1 != sk2 || vc1 != vc2 || vn.Length != vc1 || kn.Length != sk1)
          throw Changed("ключ изменился (время записи " + t1 + "/" + t2 + ", подключей " + sk1 + "/" + sk2 + "/" + kn.Length + ", значений " + vc1 + "/" + vc2 + "/" + vn.Length + ")", full);
        seenStamp.Add(t2); seenSk.Add(sk2); seenVc.Add(vc2); seenVn.Add(vn); seenRaw.Add(vr); seenKn.Add(kn);
        for (int i = kn.Length - 1; i >= 0; i--) todo.Push(s + "\\" + kn[i]);
      }
      /*HOOK:Tree.walked:pre*/
      // Второй проход по тем же дескрипторам: ни один прочитанный ключ не менялся, пока читались остальные
      for (int i = 0; i < seenH.Count; i++) {
        Recheck(seenH[i], seenVn[i], seenRaw[i], seenFull[i], "после чтения, пока читалась остальная ветка");
        if (!SameNames(seenVn[i], ValueNames(seenH[i], seenFull[i])) || !SameNames(seenKn[i], SubKeyNames(seenH[i], seenFull[i]))) throw Changed("список имён значений или подключей изменился после чтения", seenFull[i]);
        int sk, vc; long t = Stamp(seenH[i], seenFull[i], out sk, out vc);
        if (t != seenStamp[i] || sk != seenSk[i] || vc != seenVc[i]) throw Changed("ключ изменился (время записи " + seenStamp[i] + " -> " + t + ", подключей " + seenSk[i] + " -> " + sk + ", значений " + seenVc[i] + " -> " + vc + ")", seenFull[i]);
      }
    } catch (Exception e) { prim = e; throw; }
    finally { CloseAll(seenH, seenFull, prim); }
    return outp.ToArray();
  }
  // Закрыть все дескрипторы списка (каждый с проверкой кода). Ошибки закрытия не теряются: собираются в одно
  // исключение, и текст исходной ошибки prior (из-за которой закрываем) остаётся в начале сообщения.
  public static void CloseAll(List<IntPtr> hs, List<string> where, Exception prior) {
    List<string> bad = new List<string>(); int code = 0;
    for (int i = hs.Count - 1; i >= 0; i--) {
      if (hs[i] == IntPtr.Zero) continue;
      int c = RegCloseKey(hs[i]); hs[i] = IntPtr.Zero;
      if (c != 0) { bad.Add("закрытие ключа " + where[i] + ": код " + c + " (" + Text(c) + ")"); code = c; }
    }
    if (bad.Count == 0) return;
    string m = String.Join("; ", bad.ToArray());
    if (prior != null) m = prior.Message + "; кроме того, " + m;
    throw new FiRegError(code, m);
  }
  // Подключи ключа с выбранными значениями. rev7.4.1 (дефект REGRACE): у КАЖДОГО подключа на его же открытом
  // дескрипторе RegQueryInfoKey до и после чтения значений (время записи, число подключей и значений), расхождение =
  // СТОП; все дескрипторы подключей остаются открытыми до конца, и после повторной проверки родителя каждый подключ
  // проверяется ещё раз на том же дескрипторе (изменение подключа, уже прочитанного раньше других, = СТОП).
  // В 7.4 подключ не проверялся вовсе: значение, изменённое или удалённое во время чтения, давало смесь состояний,
  // а удалённое значение выглядело как «значения нет». Результат: null = ключа нет; иначе массив Hashtable
  // { Name = полный путь; Child = имя; View = 32/64; <имя значения> = значение (raw = FiRegRaw, иначе разобранное) или null }.
  static Hashtable[] SubKeysCore(string root, string sub, int view, string[] values, bool raw) {
    string full = RootName(root) + "\\" + sub;
    IntPtr h = Open(root, sub, view);
    if (h == IntPtr.Zero) return null;
    List<Hashtable> o = new List<Hashtable>(); Exception prim = null;
    List<IntPtr> ch = new List<IntPtr>(); List<string> cw = new List<string>();
    List<long> ct = new List<long>(); List<int> csk = new List<int>(); List<int> cvc = new List<int>(); List<FiRegRaw[]> craw = new List<FiRegRaw[]>();
    ch.Add(h); cw.Add(full);   // родитель закрывается последним (CloseAll идёт с конца)
    try {
      int sk1, vc1, sk2, vc2; long t1 = Stamp(h, full, out sk1, out vc1);
      string[] kn = SubKeyNames(h, full);
      /*HOOK:SubKeys.listed:full*/
      foreach (string n in kn) {
        string cf = full + "\\" + n;
        IntPtr c = OpenChild(h, n, full, view);
        ch.Add(c); cw.Add(cf);
        int a1, b1, a2, b2; long c1 = Stamp(c, cf, out a1, out b1);
        /*HOOK:SubKeys.child.stamped:cf*/
        Hashtable e = new Hashtable(StringComparer.OrdinalIgnoreCase);
        e["Name"] = cf; e["Child"] = n; e["View"] = view;
        FiRegRaw[] rr = new FiRegRaw[values.Length];
        for (int j = 0; j < values.Length; j++) { string v = values[j]; FiRegRaw r = Raw(c, v, cf); rr[j] = r; e[v] = (raw || r == null) ? (object)r : Decode(r, v, cf); }
        /*HOOK:SubKeys.child.read:cf*/
        Recheck(c, values, rr, cf, "между чтением и проверкой подключа");
        long c2 = Stamp(c, cf, out a2, out b2);
        if (c1 != c2 || a1 != a2 || b1 != b2) throw Changed("подключ изменился (время записи " + c1 + "/" + c2 + ", подключей " + a1 + "/" + a2 + ", значений " + b1 + "/" + b2 + ")", cf);
        ct.Add(c2); csk.Add(a2); cvc.Add(b2); craw.Add(rr);
        o.Add(e);
      }
      /*HOOK:SubKeys.children.done:full*/
      long t2 = Stamp(h, full, out sk2, out vc2);
      if (t1 != t2 || sk1 != sk2 || vc1 != vc2 || kn.Length != sk1) throw Changed("ключ изменился (время записи " + t1 + "/" + t2 + ", подключей " + sk1 + "/" + sk2 + "/" + kn.Length + ", значений " + vc1 + "/" + vc2 + ")", full);
      if (!SameNames(kn, SubKeyNames(h, full))) throw Changed("список подключей изменился", full);
      for (int i = 0; i < ct.Count; i++) {
        Recheck(ch[i + 1], values, craw[i], cw[i + 1], "после чтения, пока читались другие подключи");
        int a3, b3; long c3 = Stamp(ch[i + 1], cw[i + 1], out a3, out b3);
        if (c3 != ct[i] || a3 != csk[i] || b3 != cvc[i]) throw Changed("подключ изменился после чтения (время записи " + ct[i] + " -> " + c3 + ", подключей " + csk[i] + " -> " + a3 + ", значений " + cvc[i] + " -> " + b3 + ")", cw[i + 1]);
      }
    } catch (Exception e) { prim = e; throw; }
    finally { CloseAll(ch, cw, prim); }
    return o.ToArray();
  }
  public static Hashtable[] SubKeys(string root, string sub, int view, string[] values) { return SubKeysCore(root, sub, view, values, false); }
  // rev7.4.1: то же, но значения как есть (FiRegRaw: тип и байты), без разбора: строгий разбор делает вызывающий
  // (StrictText для DisplayName/ProductName, Lossless для DisplayVersion)
  public static Hashtable[] SubKeysRaw(string root, string sub, int view, string[] values) { return SubKeysCore(root, sub, view, values, true); }
  // rev7.4.1 (дефект строгих типов): текст для сравнения. null = значения нет. Только REG_SZ (1) и REG_EXPAND_SZ (2,
  // без подстановки переменных); правила строки те же, что у Decode (нечётная длина, 0 внутри = СТОП, завершающие
  // нули отбрасываются). Любой другой тип = СТОП: байты не превращаются в текст (в 7.4 Decode возвращал byte[], и
  // "$x" -match '^Python 3\.14' на массиве байтов молча давал «не найдено»).
  public static string StrictText(FiRegRaw r, string name, string where) {
    if (r == null) return null;
    if (r.Type != 1 && r.Type != 2) throw Err("значение [" + name + "] типа " + r.Type + " (" + TypeName(r.Type) + "), ожидается строка REG_SZ или REG_EXPAND_SZ", where, ERROR_INVALID_DATA);
    return (string)Decode(r, name, where);
  }
  // rev7.4.1: значение для списка программ без потерь: строка (REG_SZ/REG_EXPAND_SZ, строгий разбор) или, для любого
  // другого типа, "\0type=<тип>;<base64 байтов>" (знак 0 в начале строгая строка содержать не может: обе формы различимы)
  public static string Lossless(FiRegRaw r, string name, string where) {
    if (r == null) return null;
    if (r.Type == 1 || r.Type == 2) return (string)Decode(r, name, where);
    return "\0type=" + r.Type + ";" + Convert.ToBase64String(r.Data);
  }
  public static string TypeName(int t) {
    switch (t) { case 0: return "REG_NONE"; case 1: return "REG_SZ"; case 2: return "REG_EXPAND_SZ"; case 3: return "REG_BINARY"; case 4: return "REG_DWORD";
      case 5: return "REG_DWORD_BIG_ENDIAN"; case 6: return "REG_LINK"; case 7: return "REG_MULTI_SZ"; case 8: return "REG_RESOURCE_LIST"; case 11: return "REG_QWORD"; default: return "неизвестный тип"; }
  }
  // Значения одного ключа: null = ключа нет; иначе Hashtable имя -> значение (null = значения нет).
  // Пустой список имён = все значения ключа (с проверкой, что ключ не менялся во время чтения).
  // rev7.4.1: сравнивается и число подключей (в 7.4 только время записи и число значений).
  public static Hashtable Values(string root, string sub, int view, string[] names) {
    string full = RootName(root) + "\\" + sub;
    IntPtr h = Open(root, sub, view);
    if (h == IntPtr.Zero) return null;
    Hashtable r = new Hashtable(StringComparer.OrdinalIgnoreCase); Exception prim = null;
    try {
      int sk1, vc1, sk2, vc2; long t1 = Stamp(h, full, out sk1, out vc1);
      /*HOOK:Values.stamped:full*/
      bool all = names == null || names.Length == 0;
      string[] list = all ? ValueNames(h, full) : names;
      if (all && list.Length != vc1) throw Changed("число значений " + vc1 + "/" + list.Length, full);
      FiRegRaw[] rr = new FiRegRaw[list.Length];
      for (int j = 0; j < list.Length; j++) {
        string v = list[j]; FiRegRaw x = Raw(h, v, full); rr[j] = x;
        if (x == null && all) throw Changed("значение [" + v + "] исчезло", full);
        r[v] = x == null ? null : Decode(x, v, full);
      }
      /*HOOK:Values.read:full*/
      Recheck(h, list, rr, full, "между чтением и проверкой ключа");
      if (all && !SameNames(list, ValueNames(h, full))) throw Changed("список имён значений изменился", full);
      long t2 = Stamp(h, full, out sk2, out vc2);
      if (t1 != t2 || sk1 != sk2 || vc1 != vc2) throw Changed("ключ изменился (время записи " + t1 + "/" + t2 + ", подключей " + sk1 + "/" + sk2 + ", значений " + vc1 + "/" + vc2 + ")", full);
    } catch (Exception e) { prim = e; throw; }
    finally { Close(h, full, prim); }
    return r;
  }
  // rev7.4.1 (дефект EnvRawLine): одна переменная окружения из реестра на ОДНОМ дескрипторе (64-бит; ключи Environment
  // не перенаправляются). Ключа нет = исключение (ключ Environment есть всегда; в 7.4 его отсутствие давало «переменной
  // нет»). Значения нет = null. RegQueryInfoKey до и после чтения на том же дескрипторе, расхождение = исключение.
  // Закрытие с проверкой кода, исходная ошибка не теряется.
  public static FiRegRaw EnvRaw(string root, string sub, string name) {
    string full = RootName(root) + "\\" + sub;
    IntPtr h = Open(root, sub, 64);
    if (h == IntPtr.Zero) throw new FiRegError(ERROR_FILE_NOT_FOUND, "ключ " + full + " не найден (он есть всегда; переменную " + name + " проверить нельзя)");
    Exception prim = null;
    try {
      int sk1, vc1, sk2, vc2; long t1 = Stamp(h, full, out sk1, out vc1);
      /*HOOK:EnvRaw.stamped:full*/
      FiRegRaw r = Raw(h, name, full);
      /*HOOK:EnvRaw.read:full*/
      Recheck(h, new string[] { name }, new FiRegRaw[] { r }, full, "между чтением и проверкой переменной");
      long t2 = Stamp(h, full, out sk2, out vc2);
      if (t1 != t2 || sk1 != sk2 || vc1 != vc2) throw Changed("ключ изменился при чтении переменной " + name + " (время записи " + t1 + "/" + t2 + ", подключей " + sk1 + "/" + sk2 + ", значений " + vc1 + "/" + vc2 + ")", full);
      return r;
    } catch (Exception e) { prim = e; throw; }
    finally { Close(h, full, prim); }
  }
  // Сырое значение одного ключа: null = ключа нет. rev7.4.1: инструкция им больше не пользуется (EnvRawLine = EnvRaw);
  // оставлено для старых тестов, тоже со штампом до и после на одном дескрипторе.
  public static FiRegRaw RawOne(string root, string sub, int view, string name) {
    string full = RootName(root) + "\\" + sub;
    IntPtr h = Open(root, sub, view);
    if (h == IntPtr.Zero) return null;
    Exception prim = null;
    try {
      int sk1, vc1, sk2, vc2; long t1 = Stamp(h, full, out sk1, out vc1);
      FiRegRaw r = Raw(h, name, full);
      Recheck(h, new string[] { name }, new FiRegRaw[] { r }, full, "между чтением и проверкой");
      long t2 = Stamp(h, full, out sk2, out vc2);
      if (t1 != t2 || sk1 != sk2 || vc1 != vc2) throw Changed("ключ изменился (время записи " + t1 + "/" + t2 + ")", full);
      return r;
    } catch (Exception e) { prim = e; throw; }
    finally { Close(h, full, prim); }
  }
  // Строка снимка в читаемом виде (только для лога различий)
  public static string Preview(string line) {
    try {
      string[] f = line.Split('|');
      if (f.Length == 6 && f[0] == "ENV") {
        // ENV|область|имя|тип|длина|base64 (переменная окружения из реестра)
        object ev = Decode(new FiRegRaw(Int32.Parse(f[3]), Convert.FromBase64String(f[5])), f[2], "ENV " + f[1]);
        return "переменная " + f[2] + " (" + f[1] + ", тип " + f[3] + ") = " + Convert.ToString(ev);
      }
      if (f.Length != 7 || f[0] != "VAL") return line;
      FiRegRaw r = new FiRegRaw(Int32.Parse(f[4]), Convert.FromBase64String(f[6]));
      object v = Decode(r, Unesc(f[3]), Unesc(f[2]));
      string t = (v is string[]) ? String.Join(" ; ", (string[])v) : (v is byte[]) ? BitConverter.ToString((byte[])v).Replace("-", "") : Convert.ToString(v);
      return Unesc(f[2]) + " [" + Unesc(f[3]) + "] (" + f[1] + "-бит, тип " + f[4] + ") = " + t;
    } catch (Exception e) { return line + " (не разобрать: " + e.Message + ")"; }
  }
  // ---- WinHTTP. Память под строки освобождается GlobalFree всегда (и при ошибке), код GlobalFree проверяется.
  static string Ptr(IntPtr p) { return p == IntPtr.Zero ? "" : Marshal.PtrToStringUni(p); }
  static void FreeAll(IntPtr[] ps, string what, Exception prior) {
    List<string> bad = new List<string>();
    foreach (IntPtr p in ps) {
      if (p == IntPtr.Zero) continue;
      if (GlobalFree(p) != IntPtr.Zero) { int c = Marshal.GetLastWin32Error(); bad.Add("код " + c + " (" + Text(c) + ")"); }
    }
    if (bad.Count == 0) return;
    string m = "GlobalFree после " + what + ": " + String.Join(", ", bad.ToArray());
    if (prior != null) m = prior.Message + "; кроме того, " + m;
    throw new FiRegError(-3, m);
  }
  // Прокси WinHTTP по умолчанию: [0] тип доступа числом, [1] прокси, [2] исключения. Ошибка API = исключение.
  public static string[] WinHttpDefault() {
    WINHTTP_PROXY_INFO p = new WINHTTP_PROXY_INFO();
    if (!WinHttpGetDefaultProxyConfiguration(ref p)) { int c = Marshal.GetLastWin32Error(); throw Err("WinHttpGetDefaultProxyConfiguration", "", c); }
    string proxy = null, bypass = null; Exception prim = null;
    try { proxy = Ptr(p.lpszProxy); bypass = Ptr(p.lpszProxyBypass); }
    catch (Exception e) { prim = e; throw; }
    finally { FreeAll(new IntPtr[] { p.lpszProxy, p.lpszProxyBypass }, "WinHttpGetDefaultProxyConfiguration", prim); }
    return new string[] { p.dwAccessType.ToString(), proxy, bypass };
  }
  // Настройки прокси текущего пользователя: [0] "ok" или "none" (ERROR_FILE_NOT_FOUND: настроек нет, по документации
  // Microsoft это не ошибка), [1] автообнаружение 1/0, [2] адрес PAC, [3] прокси, [4] исключения. Любой другой код = исключение.
  public static string[] WinHttpUser() {
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG p = new WINHTTP_CURRENT_USER_IE_PROXY_CONFIG();
    if (!WinHttpGetIEProxyConfigForCurrentUser(ref p)) {
      int c = Marshal.GetLastWin32Error();
      if (c == ERROR_FILE_NOT_FOUND) return new string[] { "none", "0", "", "", "" };
      throw Err("WinHttpGetIEProxyConfigForCurrentUser", "", c);
    }
    string pac = null, proxy = null, bypass = null; Exception prim = null;
    try { pac = Ptr(p.lpszAutoConfigUrl); proxy = Ptr(p.lpszProxy); bypass = Ptr(p.lpszProxyBypass); }
    catch (Exception e) { prim = e; throw; }
    finally { FreeAll(new IntPtr[] { p.lpszAutoConfigUrl, p.lpszProxy, p.lpszProxyBypass }, "WinHttpGetIEProxyConfigForCurrentUser", prim); }
    return new string[] { "ok", p.fAutoDetect ? "1" : "0", pac, proxy, bypass };
  }
}
// rev7.4.1 (дефект TOCTOU входных файлов): requirements-py314.lock, package.json, package-lock.json, verify_locks.py.
// Каждый файл открывается CreateFileW на чтение с FILE_SHARE_READ (без FILE_SHARE_WRITE и FILE_SHARE_DELETE) и
// FILE_FLAG_OPEN_REPARSE_POINT (ссылка открывается как ссылка, а не как цель). Пока дескриптор открыт, Windows не даёт
// никому другому открыть файл на запись, удалить или переименовать его (проверено на Windows, см. отчёт); читать
// можно (pip, python, node читают с FILE_SHARE_READ). Проверки: обычный файл (не папка, не reparse point), одна
// жёсткая ссылка, итоговый путь дескриптора (GetFinalPathNameByHandle) = ожидаемый путь в этой папке (junction или
// подмена папки = другой путь), SHA-256 читается через ЭТОТ дескриптор. Повторная проверка перед каждым
// использованием и после него: тот же файл (том, номер файла), тот же размер, тот же путь, тот же SHA-256.
// Чего это НЕ даёт: защиты от ядра, драйвера, прямой записи в том администратором и от уже существующего отображения
// файла в память на запись (его изменение видно только по SHA-256 при следующей проверке); между блоками (файлы
// освобождены) защиты нет, есть только повторная сверка в начале следующего блока.
public static class FiInput741 {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string path, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern int GetFinalPathNameByHandleW(IntPtr h, StringBuilder buf, int len, int flags);
  // BY_HANDLE_FILE_INFORMATION: FILETIME = два DWORD (выравнивание 4 байта; с полями long структура сдвигалась, найдено на Windows)
  [StructLayout(LayoutKind.Sequential)] struct BHFI { public uint Attr; public uint CreatedLow, CreatedHigh, AccessedLow, AccessedHigh, WrittenLow, WrittenHigh; public uint Volume; public uint SizeHigh; public uint SizeLow; public uint Links; public uint IndexHigh; public uint IndexLow; }
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(IntPtr h, out BHFI info);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadFile(IntPtr h, byte[] buf, int len, out int got, IntPtr overlapped);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetFilePointerEx(IntPtr h, long dist, out long pos, int method);
  const uint GENERIC_READ = 0x80000000, FILE_SHARE_READ = 1, OPEN_EXISTING = 3, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
  const uint ATTR_DIRECTORY = 0x10, ATTR_REPARSE = 0x400;
  sealed class Held { public string Name, Path, Sha; public IntPtr H; public uint Volume, IndexHigh, IndexLow; public long Size; }
  static readonly List<Held> held = new List<Held>();
  static string folder;
  public static int Count { get { return held.Count; } }
  public static string Folder { get { return folder; } }
  static string Text(int code) { return new System.ComponentModel.Win32Exception(code).Message; }
  static BHFI Info(Held x) {
    BHFI i;
    if (!GetFileInformationByHandle(x.H, out i)) { int c = Marshal.GetLastWin32Error(); throw new Exception("входной файл " + x.Path + ": GetFileInformationByHandle код " + c + " (" + Text(c) + ")"); }
    return i;
  }
  static string Final(Held x) {
    StringBuilder b = new StringBuilder(1024);
    int n = GetFinalPathNameByHandleW(x.H, b, b.Capacity, 0);
    if (n <= 0 || n >= b.Capacity) { int c = Marshal.GetLastWin32Error(); throw new Exception("входной файл " + x.Path + ": GetFinalPathNameByHandle код " + c + " (" + Text(c) + ")"); }
    return b.ToString();
  }
  // SHA-256 содержимого, прочитанного через удерживаемый дескриптор (с начала файла до конца)
  static string Hash(Held x, out long total) {
    long pos;
    if (!SetFilePointerEx(x.H, 0, out pos, 0)) { int c = Marshal.GetLastWin32Error(); throw new Exception("входной файл " + x.Path + ": SetFilePointerEx код " + c + " (" + Text(c) + ")"); }
    using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create()) {
      byte[] buf = new byte[65536]; int got; total = 0;
      while (true) {
        if (!ReadFile(x.H, buf, buf.Length, out got, IntPtr.Zero)) { int c = Marshal.GetLastWin32Error(); throw new Exception("входной файл " + x.Path + ": ReadFile код " + c + " (" + Text(c) + ")"); }
        if (got == 0) break;
        sha.TransformBlock(buf, 0, got, null, 0); total += got;
      }
      sha.TransformFinalBlock(new byte[0], 0, 0);
      return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
    }
  }
  // Проверка одного удерживаемого файла; first = первая проверка (запомнить том, номер файла, размер)
  static string Check(Held x, string expectSha, bool first, string why) {
    BHFI i = Info(x);
    if ((i.Attr & ATTR_DIRECTORY) != 0) throw new Exception("входной файл " + x.Path + " = папка");
    if ((i.Attr & ATTR_REPARSE) != 0) throw new Exception("входной файл " + x.Path + " = ссылка (reparse point: symlink/junction/другое), а не обычный файл");
    if (i.Links != 1) throw new Exception("у входного файла " + x.Path + " жёстких ссылок " + i.Links + " (нужна ровно 1: тот же файл доступен под другим именем)");
    string fin = Final(x), want = "\\\\?\\" + x.Path;
    if (!String.Equals(fin, want, StringComparison.OrdinalIgnoreCase)) throw new Exception("входной файл " + x.Path + " на самом деле " + fin + " (путь идёт через ссылку/junction или папку подменили)");
    long size = ((long)i.SizeHigh << 32) | i.SizeLow, total;
    string h = Hash(x, out total);
    if (total != size) throw new Exception("входной файл " + x.Path + ": прочитано " + total + " байт при размере " + size);
    if (first) { x.Volume = i.Volume; x.IndexHigh = i.IndexHigh; x.IndexLow = i.IndexLow; x.Size = size; x.Sha = h; }
    else if (i.Volume != x.Volume || i.IndexHigh != x.IndexHigh || i.IndexLow != x.IndexLow) throw new Exception("входной файл " + x.Path + " " + why + ": это уже другой файл (том/номер файла)");
    if (h != expectSha || (!first && (size != x.Size || h != x.Sha))) throw new Exception("входной файл " + x.Path + " " + why + ": SHA-256 " + h + " (" + size + " байт), ожидается " + expectSha);
    return x.Name + " " + h + " (" + size + " байт, ссылок 1, " + fin + ")";
  }
  static string CloseAllText() {
    List<string> bad = new List<string>();
    for (int k = held.Count - 1; k >= 0; k--) {
      if (!CloseHandle(held[k].H)) { int c = Marshal.GetLastWin32Error(); bad.Add("закрытие " + held[k].Path + ": код " + c + " (" + Text(c) + ")"); }
    }
    held.Clear(); folder = null;
    return String.Join("; ", bad.ToArray());
  }
  static readonly Dictionary<string, string> expect = new Dictionary<string, string>(StringComparer.Ordinal);
  // Открыть и проверить все входные файлы папки dir. Любая ошибка = исключение, уже открытые дескрипторы закрываются
  // (ошибка закрытия добавляется к тексту исходной ошибки).
  public static string[] Lock(string dir, string[] names, string[] shas) {
    if (held.Count > 0) throw new Exception("входные файлы уже удерживаются (сначала Unlock)");
    if (names == null || shas == null || names.Length == 0 || names.Length != shas.Length) throw new Exception("неверный список входных файлов");
    if (String.IsNullOrEmpty(dir) || !System.IO.Path.IsPathRooted(dir)) throw new Exception("неверная папка входных файлов " + dir);
    string d = System.IO.Path.GetFullPath(dir).TrimEnd('\\');
    List<string> outp = new List<string>();
    try {
      expect.Clear(); folder = d;
      for (int k = 0; k < names.Length; k++) {
        if (names[k].IndexOfAny(new char[] { '\\', '/', ':' }) >= 0) throw new Exception("неверное имя входного файла " + names[k]);
        string path = d + "\\" + names[k];
        IntPtr h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h == new IntPtr(-1)) {
          int c = Marshal.GetLastWin32Error();
          if (c == 2 || c == 3) throw new Exception("нет входного файла " + path);
          if (c == 32) throw new Exception("входной файл " + path + " открыт другой программой на запись или удаление (код 32): проверенный файл нельзя закрепить");
          throw new Exception("входной файл " + path + " не открывается: код " + c + " (" + Text(c) + ")");
        }
        Held x = new Held(); x.Name = names[k]; x.Path = path; x.H = h; held.Add(x);
        expect[names[k]] = shas[k];
        outp.Add(Check(x, shas[k], true, "при закреплении"));
      }
    } catch (Exception e) {
      string c = CloseAllText();
      throw new Exception(e.Message + (c.Length > 0 ? "; кроме того, " + c : ""));
    }
    return outp.ToArray();
  }
  // Повторная проверка всех удерживаемых файлов (перед использованием why). Расхождение = исключение.
  public static string Verify(string why) {
    if (held.Count == 0) throw new Exception("входные файлы не удерживаются (проверка перед " + why + " невозможна)");
    foreach (Held x in held) Check(x, expect[x.Name], false, "перед " + why);
    return held.Count + " файла, SHA-256 и путь те же";
  }
  // Проверка после использования, затем закрытие всех дескрипторов (коды CloseHandle проверяются)
  public static string[] Unlock() {
    if (held.Count == 0) throw new Exception("входные файлы не удерживаются (проверка после использования невозможна)");
    List<string> outp = new List<string>(); Exception prim = null;
    try { foreach (Held x in held) outp.Add(Check(x, expect[x.Name], false, "после использования")); }
    catch (Exception e) { prim = e; }
    string c = CloseAllText();
    if (prim != null) throw new Exception(prim.Message + (c.Length > 0 ? "; кроме того, " + c : ""));
    if (c.Length > 0) throw new Exception(c);
    return outp.ToArray();
  }
  // Для trap при остановке блока: закрыть всё без проверки, текст для журнала ("" = ничего не удерживалось)
  public static string ReleaseAll() {
    if (held.Count == 0) return "";
    int n = held.Count; string c = CloseAllText();
    return " (входные файлы освобождены: " + n + (c.Length > 0 ? "; " + c : "") + ")";
  }
}
'@
  $global:REGVIEWS = @(64, 32)   # оба представления реестра; порядок фиксирован
  function global:RegSplit([string]$path) {
    # 'HKCU:\...' / 'HKLM:\...' -> @(раздел, путь). Другое = СТОП
    if ($path -notmatch '^(HKCU|HKLM):\\(.+)$') { throw "СТОП: неизвестный раздел реестра $path" }
    return @($Matches[1], $Matches[2])
  }
  function global:RegNames($values) {
    # Список имён значений строго как [string[]]: не передан = пустой список (а не один $null = значение по умолчанию)
    if ($null -eq $values) { return ,([string[]]@()) }
    return ,([string[]]@($values))
  }
  function global:RegFail([string]$path, [int]$view, $err) {
    $x = $err.Exception; if ($x.InnerException) { $x = $x.InnerException }
    return "СТОП: реестр $path ($view-бит) не читается: $($x.Message -replace '^СТОП: ', '')"
  }
  function global:RegSubKeysStrict([string]$path, [string[]]$values, [int]$view) {
    # Подключи ключа в представлении $view (64/32): $null = ключа нет; иначе массив Hashtable
    # { Name = полный путь; Child = имя; View = 64/32; <имя значения> = значение или $null }. Любая ошибка = СТОП
    $rs = RegSplit $path
    try { $r = [FiReg74]::SubKeys($rs[0], $rs[1], $view, (RegNames $values)) } catch { throw (RegFail $path $view $_) }
    if ($null -eq $r) { return $null }
    return ,$r
  }
  function global:RegSubKeysRaw([string]$path, [string[]]$values, [int]$view) {
    # rev7.4.1: то же, что RegSubKeysStrict, но значения как есть (FiRegRaw: тип и байты) для строгого разбора
    # вызывающим ([FiReg74]::StrictText / [FiReg74]::Lossless). Каждый подключ проверяется на изменение во время чтения
    $rs = RegSplit $path
    try { $r = [FiReg74]::SubKeysRaw($rs[0], $rs[1], $view, (RegNames $values)) } catch { throw (RegFail $path $view $_) }
    if ($null -eq $r) { return $null }
    return ,$r
  }
  function global:RegText($raw, [string]$name, [string]$where) {
    # rev7.4.1: строгий текст значения: $null = значения нет; строка REG_SZ/REG_EXPAND_SZ; любой другой тип,
    # нечётная длина, 0 внутри строки = СТОП (байты в текст не превращаются)
    try { return [FiReg74]::StrictText($raw, $name, $where) } catch { $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }; throw "СТОП: $($x.Message)" }
  }
  function global:RegValuesStrict([string]$path, [string[]]$values, [int]$view) {
    # Значения одного ключа в представлении $view: $null = ключа нет; иначе Hashtable имя -> значение
    # ($null = значения нет). Пустой список имён = все значения ключа. Любая другая ошибка = СТОП
    $rs = RegSplit $path
    try { return [FiReg74]::Values($rs[0], $rs[1], $view, (RegNames $values)) } catch { throw (RegFail $path $view $_) }
  }
  function global:RegTreeStrict([string]$path, [int]$view) {
    # Вся ветка без потерь (строки KEY|вид|путь и VAL|вид|путь|имя|тип|длина|base64). $null = ключа нет
    $rs = RegSplit $path
    try { $r = [FiReg74]::Tree($rs[0], $rs[1], $view) } catch { throw (RegFail $path $view $_) }
    if ($null -eq $r) { return $null }
    return ,$r
  }
  function global:EnvRegStrict([string]$name, [string]$scope) {
    # Постоянная переменная окружения пользователя (HKCU\Environment) или машины (Session Manager\Environment),
    # как она записана (без раскрытия %VAR%). $null = не задана. Ключи общие для 32/64 (не перенаправляются),
    # читаются в 64-битном представлении. Ключа Environment нет = тоже СТОП (он есть всегда).
    # rev7.4.1: через EnvRaw (один дескриптор, штамп до и после), как EnvRawLine. Только строка REG_SZ/REG_EXPAND_SZ
    # (StrictText): в 7.4 Decode отдавал byte[] для REG_BINARY, и "$x" молча давал текст «System.Byte[]» = СТОП теперь
    $k = if ($scope -eq 'User') { 'HKCU:\Environment' } elseif ($scope -eq 'Machine') { 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' } else { throw "СТОП: неизвестная область $scope" }
    $rs = RegSplit $k
    try { $r = [FiReg74]::EnvRaw($rs[0], $rs[1], $name); if ($null -eq $r) { return $null }; return [FiReg74]::StrictText($r, $name, $k) } catch { throw (RegFail $k 64 $_) }
  }
  function global:EnvRawLine([string]$name, [string]$scope) {
    # Та же переменная для снимка без потерь: ENV|область|имя|тип|длина|base64 или ENV|область|имя|ABSENT.
    # rev7.4.1: один дескриптор (EnvRaw): ключа нет = СТОП (в 7.4: ложное ABSENT), значения нет = ABSENT,
    # ключ изменился между двумя RegQueryInfoKey вокруг чтения = СТОП; тип и байты как есть (%VAR% не раскрывается)
    $k = if ($scope -eq 'User') { 'HKCU:\Environment' } elseif ($scope -eq 'Machine') { 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' } else { throw "СТОП: неизвестная область $scope" }
    $rs = RegSplit $k
    try { $r = [FiReg74]::EnvRaw($rs[0], $rs[1], $name) } catch { throw (RegFail $k 64 $_) }
    if ($null -eq $r) { return "ENV|$scope|$name|ABSENT" }
    return "ENV|$scope|$name|$($r.Type)|$($r.Data.Length)|$([Convert]::ToBase64String($r.Data))"
  }
  # ---- rev7.4.1: входные файлы (дефект TOCTOU). Хеши, которые сверяет шаг 1 и которые держатся до конца каждого шага
  $global:INPUTSHA = [ordered]@{
    'requirements-py314.lock' = '8e7591de58fddce4c584f12e2079b750d74be3677f8c62e1f9fdea4c427271de'
    'package.json'            = '1cfb1fa8b3897affc112d60a90589b9be269d77c690a4f688ce6da15b0ed9ab2'
    'package-lock.json'       = 'b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d'
    'verify_locks.py'         = 'f9d0e4b913a0d36f0aa150fd95464703186558ff738132cf553ca7ad716fbb2a'
  }
  function global:Lock-Inputs {
    # В начале шага: 4 входных файла ТЕКУЩЕЙ папки открываются на чтение с запретом записи, удаления и переименования
    # для всех остальных; обычный файл, одна ссылка, путь без ссылок, SHA-256 через этот же дескриптор. Иначе СТОП
    $here = (Get-Location -PSProvider FileSystem).ProviderPath
    if ([FiInput741]::Count -gt 0) { "  входные файлы ещё удерживались (блок был прерван): проверка и освобождение" | Log; Unlock-Inputs }
    try { $l = [FiInput741]::Lock($here, [string[]]@($INPUTSHA.Keys), [string[]]@($INPUTSHA.Values)) } catch { $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }; throw "СТОП: $($x.Message)" }
    foreach ($x in $l) { "  вход закреплён: $x" | Log }
  }
  function global:Assert-Inputs([string]$why) {
    # Прямо перед использованием: та же папка, те же файлы (том, номер, путь), тот же SHA-256 через удерживаемые дескрипторы
    $here = (Get-Location -PSProvider FileSystem).ProviderPath
    Need ([FiInput741]::Count -gt 0) "входные файлы не удерживаются (проверка перед $why невозможна)"
    Need ($here.TrimEnd('\') -ieq [FiInput741]::Folder) "текущая папка $here, а входные файлы закреплены в $([FiInput741]::Folder)"
    try { $r = [FiInput741]::Verify($why) } catch { $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }; throw "СТОП: $($x.Message)" }
    "  входы перед ${why}: $r" | Log
  }
  function global:Unlock-Inputs {
    # В конце шага (до «ШАГ N: OK»): проверка после использования, затем освобождение
    try { $l = [FiInput741]::Unlock() } catch { $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }; throw "СТОП: $($x.Message)" }
    foreach ($x in $l) { "  вход после использования: $x" | Log }
  }
  function global:VL {
    # Единственный способ запустить verify_locks.py проверенным Python 3.12.10: сначала Assert-Inputs (тот же файл,
    # те же байты). Вне шага (например, Assert-NodeNpm, вызванный отдельно) файлы закрепляются только на время запуска
    $tmp = ([FiInput741]::Count -eq 0)
    if ($tmp) { Lock-Inputs }
    $err = $null
    try { Assert-Inputs "verify_locks.py $($args[0])"; Run $CHKPY -I -B verify_locks.py @args } catch { $err = $_ }
    if ($tmp) {
      try { Unlock-Inputs }
      catch { if ($null -ne $err) { throw "СТОП: $("$err" -replace '^СТОП: ', ''); кроме того, $("$_" -replace '^СТОП: ', '')" }; throw }
    }
    if ($null -ne $err) { throw $err }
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
  function global:Py314Texts($raw, [string]$name, [string]$where) {
    # rev7.4.1: тексты значения для сравнения с '^Python 3\.14': нет значения = ничего; REG_SZ = строка как записана;
    # REG_EXPAND_SZ = строка как записана и (если в ней есть %) после подстановки переменных этого окна.
    # Другой тип или испорченная строка = СТОП (RegText)
    $t = RegText $raw $name $where
    if ($null -eq $t) { return ,([string[]]@()) }
    if ($raw.Type -eq 2 -and $t.Contains('%')) { return ,([string[]]@($t, [Environment]::ExpandEnvironmentVariables($t))) }
    return ,([string[]]@($t))
  }
  function global:Find-Python314 {
    # Все известные мне способы найти уже установленный Python 3.14 или его остатки. Только чтение.
    # Любая находка или невозможность проверить = неоднозначность = СТОП до установщика.
    # rev7.2: каждый источник читается строго (RegSubKeysStrict/DirStrict/ListStrict): ключа или папки нет =
    # норма; ошибка доступа, перечисления или чтения = находка «проверить не удалось» (тоже СТОП), а не «нет».
    $f = New-Object System.Collections.Generic.List[string]
    # rev7.4: ветки реестра 1, 2 и 4 читаются в ОБОИХ представлениях (64 и 32 бит, явный флаг), а не по пути
    # WOW6432Node; так видны и 32-битные установки (PEP 514 тег 3.14-32 в HKLM\SOFTWARE 32-бит и в HKCU).
    # 1. PEP 514: любой поставщик (PythonCore, ContinuumAnalytics, ...) с тегом 3.14* (включая 3.14-32, 3.14t)
    foreach ($view in $REGVIEWS) {
      foreach ($root in 'HKCU:\Software\Python', 'HKLM:\SOFTWARE\Python') {
        try {
          $cos = RegSubKeysStrict $root @() $view
          if ($null -ne $cos) {
            foreach ($co in $cos) {
              $tags = RegSubKeysStrict "$root\$($co.Child)" @() $view
              if ($null -eq $tags) { throw "ключ $($co.Name) исчез во время чтения" }
              foreach ($tag in $tags) { if ($tag.Child -match '^3\.14') { $f.Add("PEP 514 ($view-бит): $($tag.Name)") } }
            }
          }
        } catch { $f.Add("PEP 514: $root ($view-бит) проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
      }
    }
    # 2. Видимые записи «Программы и компоненты» (HKCU и HKLM, 64 и 32 бит)
    foreach ($view in $REGVIEWS) {
      foreach ($u in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
        try {
          $es = RegSubKeysRaw $u @('DisplayName') $view     # массив целиком (не через конвейер); $null = ветки нет
          # rev7.4.1: DisplayName только строкой (REG_SZ/REG_EXPAND_SZ); другой тип, нечётная длина, 0 внутри = «проверить
          # не удалось». Нет значения = запись не видна в «Программах и компонентах» (так у обновлений и компонентов),
          # пропускается. REG_EXPAND_SZ сравнивается и как записан, и после подстановки переменных окна
          if ($null -ne $es) { foreach ($e in $es) { foreach ($t in @(Py314Texts $e['DisplayName'] 'DisplayName' $e['Name'])) { if ($t -match '^Python 3\.14') { $f.Add("Uninstall ($view-бит): $($e.Name) = $t") } } } }
        } catch { $f.Add("Uninstall: $u ($view-бит) проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
      }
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
    $noPN = 0
    foreach ($view in $REGVIEWS) {
      foreach ($pr in 'HKLM:\SOFTWARE\Classes\Installer\Products', 'HKCU:\Software\Microsoft\Installer\Products') {
        try {
          $es = RegSubKeysRaw $pr @('ProductName') $view
          # rev7.4.1: ProductName только строкой; нет значения = пропуск (имя продукта независимо проверяет источник 3,
          # Windows Installer API; число таких ключей пишется в журнал)
          if ($null -ne $es) { foreach ($e in $es) {
            if ($null -eq $e['ProductName']) { $noPN++; continue }
            foreach ($t in @(Py314Texts $e['ProductName'] 'ProductName' $e['Name'])) { if ($t -match '^Python 3\.14') { $f.Add("Installer\Products ($view-бит): $($e.Name) = $t") } }
          } }
        } catch { $f.Add("Installer\Products: $pr ($view-бит) проверить не удалось: $($_.Exception.Message -replace '^СТОП: ', '')") }
      }
    }
    LogW "  Find-Python314: ключей Installer\Products без ProductName (оба представления): $noPN"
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
  # rev7.4: формат строк снимка KEY|вид|путь, VAL|вид|путь|имя|тип|длина|base64, MISSING|вид|путь. HKCU\Software
  # Windows не делит на 32/64 (общий ключ), поэтому та же ветка видна в обоих представлениях и разрешена в обоих.
  $global:REG_ADD_OK = '^KEY\|(64|32)\|HKEY_CURRENT_USER\\Software\\Python$|^(KEY|VAL)\|(64|32)\|HKEY_CURRENT_USER\\Software\\Python\\PythonCore(\||$)|^(KEY|VAL)\|(64|32)\|HKEY_CURRENT_USER\\Software\\Python\\PythonCore\\3\.14(\||\\|$)'
  $global:REG_DEL_OK = '^MISSING\|(64|32)\|HKEY_CURRENT_USER\\Software\\Python$'

  # prefix npm из окружения запоминается ДО очистки: npm.cmd в обычном окне использовал бы его (шаг 1)
  $global:NPM_ENV_PFX = @(@(Get-ChildItem Env: | Where-Object { $_.Name -match '^npm_config_prefix$' } | ForEach-Object { $_.Value }) +
                          @('User', 'Machine' | ForEach-Object { EnvRegStrict 'npm_config_prefix' $_ }) |
                          Where-Object { "$_".Trim() -ne '' })
  # rev7.3: netsh.exe для проверки WinHTTP Advanced Proxy: путь из API Windows (не из переменных окружения), подпись Microsoft
  $global:NETSHEXE = [System.IO.Path]::Combine([Environment]::GetFolderPath('System'), 'netsh.exe')
  $null = Assert-Signed $NETSHEXE '^CN=Microsoft Windows,' 'netsh.exe' $ROOTS_WINDOWS 'Catalog'
  # Окружение этого окна: убрать унаследованные PIP_* и npm_config_*, остановиться на прокси/сертификатах
  Clear-ToolEnv
  Assert-NetEnv

  # Python для проверок: существующий 3.12.10, только читает файлы (-I: без чужих настроек, -B: без .pyc)
  # Дальше все программы вызываются по полному пути, найденному и проверенному здесь,
  # а не по имени: подложенный позже в PATH файл с тем же именем не будет запущен.
  $global:PYL = (Get-Command py.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
  $null = Assert-Signed $PYL '^CN=Python Software Foundation,' 'лаунчер py' $ROOTS_PSF
  $global:CHKPY = RunOne $PYL -3.12 -I -c "import sys; print(sys.executable)"
  Need (Test-Path -LiteralPath $CHKPY -PathType Leaf) "не найден $CHKPY"
  $v = RunOne $CHKPY -I -B -c "import platform, struct; print(platform.python_version(), struct.calcsize('P')*8)"
  Need ($v -eq '3.12.10 64') "Python для проверок: '$v', ожидается '3.12.10 64'"
  $null = Assert-Signed $CHKPY '^CN=Python Software Foundation,' 'Python для проверок' $ROOTS_PSF

  # Node и npm: какие именно файлы будут запускаться
  $n = Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
  $global:NODEEXE = $n.Source
  $global:NODEDIR = Split-Path -Parent $NODEEXE
  $nodeh = Assert-Signed $NODEEXE '^CN=OpenJS Foundation, O=OpenJS Foundation,' 'node.exe' $ROOTS_OPENJS
  # rev7.4: node.exe из официального node-v24.24.0-win-x64.zip (= из node-v24.24.0-x64.msi, сверено пофайлово);
  # SHA-256 архивов сверены с SHASUMS256.txt, подписанным ключом выпуска Node.js 5BE8A3F6…B168D356
  Need ($nodeh -eq '48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e') "node.exe не из официального Node 24.24.0 win-x64: SHA-256 $nodeh"
  Need ((RunOne $NODEEXE -p "process.execPath") -eq $NODEEXE) "node.exe сообщает другой путь"
  $global:NODESHA = '48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e'   # = $nodeh, проверено строкой выше
  # npm запускается ТОЛЬКО через NpmRun/NpmOut/NpmOne/NpmPrefix (Assert-NodeNpm, затем $NODEEXE $NPMCLI).
  # npm.cmd и npm.ps1 не запускаются никогда:
  # они сами выбирают npm-cli.js (если в <prefix>\node_modules\npm есть другой npm, запускают его).
  $global:NPMDIR = Join-Path $NODEDIR 'node_modules\npm'
  $global:NPMCLI = Join-Path $NPMDIR 'bin\npm-cli.js'
  $global:NPMPFX = Join-Path $NPMDIR 'bin\npm-prefix.js'
  $global:NPMSELF = '1bf3a748f79d19337a52b9116cd2438bf960deb2cd5366b7a7dad7b77326174c'   # rev7.4: npm 11.21.3 из Node 24.24.0, 1927 файлов
  # npm.cmd и npm.ps1 рядом с node.exe: обычные файлы (не ссылки) и SHA-256 = официальный Node 24.24.0 win-x64 (те же, что в 24.18.1)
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
    Need ($wh -eq $wrappers[$w]) "$wp не из официального Node 24.24.0: SHA-256 $wh, ожидается $($wrappers[$w])"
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
      Need ($NPMWRAP.ContainsKey($leaf)) "по имени npm находится ${full}: такого файла нет в официальном Node 24.24.0 (допустимы только npm, npm.cmd, npm.ps1)"
      $fi = Get-Item -LiteralPath $full -Force -ErrorAction Stop
      Need (-not $fi.PSIsContainer -and -not ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint)) "$full не обычный файл (ссылка/каталог)"
      $fh = (Get-FileHash -Algorithm SHA256 -LiteralPath $full).Hash.ToLower()
      Need ($fh -eq $NPMWRAP[$leaf]) "$full не из официального Node 24.24.0: SHA-256 $fh"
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
  trap { $m = 'СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', ''); if ('FiInput741' -as [type]) { $m += [FiInput741]::ReleaseAll() }; try { [System.IO.File]::AppendAllText($global:LOG, $m + "`r`n", [System.Text.UTF8Encoding]::new($false)) } catch { [System.Console]::WriteLine($m + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $global:LOG + ': ' + $_.Exception.Message + ']') }; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  $expected = $INPUTSHA     # таблица хешей в шаге 0 (те же 4 значения, что в разделе «Файлы»)
  foreach ($f in $expected.Keys) {
    Need (Test-Path -LiteralPath $f -PathType Leaf) "нет файла $f"
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower()
    Need ($h -eq $expected[$f]) "хеш $f = $h, ожидается $($expected[$f])"
    "OK  $f  $h" | Log
  }
  # rev7.4.1: те же 4 файла закрепляются до конца шага (запись, удаление, переименование другими запрещены) и
  # проверяются строже: обычный файл, не ссылка, одна жёсткая ссылка, путь без junction, SHA-256 через дескриптор
  Lock-Inputs
  foreach ($p in '.npmrc', '.npm-cache', 'npm-logs', '.venv', 'node_modules', 'python-3.14.11-amd64.exe', 'snapshot_before.json', 'snapshot_after.json', 'snapshot_required.txt') {
    Need (-not (PathStrict $p)) "в папке уже есть $p (папка должна быть чистой)"
  }
  Need (-not (PathStrict $PYTARGET)) "папка $PYTARGET уже существует"   # rev7.2: нет доступа = СТОП, а не «папки нет»

  # Ранняя проверка: нет ли на ПК Python 3.14 или его остатков (подробно в шаге 4; там она повторяется)
  $found = @(Find-Python314)
  foreach ($x in $found) { "  найдено: $x" | Log }
  Need ($found.Count -eq 0) "найдены следы Python 3.14 ($($found.Count)), см. строки «найдено» выше"

  # npm, который будет работать: все 1927 файлов совпадают с npm из официального Node 24.24.0 win-x64
  # (сам этот npm = npm-11.21.3.tgz с точностью до концов строк CRLF, пробелов и пустой строки в конце, 18 удалённых
  # тестовых файлов и пустого .npmrc; сверено пофайлово, rev7.4). Файл npmrc в корне npm (его кладёт установщик MSI)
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
  Unlock-Inputs       # rev7.4.1: проверка после использования и освобождение
  Ok 1
}
```

Запасной способ сверки: `certutil -hashfile <файл> SHA256`, сравнить глазами с таблицей.

## Шаг 2. Lock-файлы: структура и сверка с реестрами

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { $m = 'СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', ''); if ('FiInput741' -as [type]) { $m += [FiInput741]::ReleaseAll() }; try { [System.IO.File]::AppendAllText($global:LOG, $m + "`r`n", [System.Text.UTF8Encoding]::new($false)) } catch { [System.Console]::WriteLine($m + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $global:LOG + ': ' + $_.Exception.Message + ']') }; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  # 2.1 Офлайн: только 'имя==версия' + sha256; в package-lock 114 скачиваемых записей строго
  #     https://registry.npmjs.org/<имя>/-/<имя>-<версия>.tgz + sha512; 6 inBundle без своих URL;
  #     нет link/git/file/псевдонимов/hasInstallScript; корень lock = package.json; в package.json нет scripts.
  Lock-Inputs        # rev7.4.1: входные файлы закреплены до конца шага, каждый запуск verify_locks.py (VL) после Assert-Inputs
  VL locks . "--req=$REQ"
  # 2.2 Онлайн, только чтение: каждый хеш = PyPI / npm registry; колёса подходят для CPython 3.14.11 win_amd64;
  #     нет отозванных файлов и известных уязвимостей по PyPI; os/cpu и отсутствие install-скриптов по registry.
  VL registry . "--req=$REQ" "--py=$PYVER"
  Unlock-Inputs
  Ok 2
}
```

## Шаг 3. Снимок «до»

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { $m = 'СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', ''); if ('FiInput741' -as [type]) { $m += [FiInput741]::ReleaseAll() }; try { [System.IO.File]::AppendAllText($global:LOG, $m + "`r`n", [System.Text.UTF8Encoding]::new($false)) } catch { [System.Console]::WriteLine($m + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $global:LOG + ': ' + $_.Exception.Message + ']') }; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  Lock-Inputs        # rev7.4.1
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
  VL snapshot snapshot_before.json @required @optArgs '--exclude=D:\crypto_paper\data'
  (RegState) | Set-Content -Encoding UTF8 reg_before.txt
  (NpmOut ls -g --depth=0 @NPMRO) | Set-Content -Encoding UTF8 npm_global_before.txt
  (RunOut $PYL -0p) | Set-Content -Encoding UTF8 py_list_before.txt
  (ProductList) | Set-Content -Encoding UTF8 products_before.txt
  (CertState) | Set-Content -Encoding UTF8 certs_before.txt   # rev7.4: хранилища сертификатов до установки
  "  сертификаты: $(@(Get-Content -Encoding UTF8 certs_before.txt).Count) строк в снимке" | Log
  Unlock-Inputs
  Ok 3
}
```

## Шаг 4. Установка Python 3.14.11

Ставится только для текущего пользователя, в явную пустую папку `$PYTARGET`, **без** лаунчера `py`, без PATH, без ассоциаций файлов и ярлыков. Существующий Python 3.12 и `.venv` старого бота не трогаются.

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { $m = 'СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', ''); if ('FiInput741' -as [type]) { $m += [FiInput741]::ReleaseAll() }; try { [System.IO.File]::AppendAllText($global:LOG, $m + "`r`n", [System.Text.UTF8Encoding]::new($false)) } catch { [System.Console]::WriteLine($m + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $global:LOG + ': ' + $_.Exception.Message + ']') }; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  $exe = 'python-3.14.11-amd64.exe'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -UseBasicParsing -Uri "https://www.python.org/ftp/python/3.14.11/$exe" -OutFile $exe
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLower()
  Need ($h -eq '6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae') "хеш установщика $h"
  $null = Assert-Signed (Resolve-Path -LiteralPath $exe).Path '^CN=Python Software Foundation,' 'установщик Python 3.14.11' $ROOTS_PSF   # rev7.4: + цепочка и корень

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
  $pyh = Assert-Signed $PYEXE '^CN=Python Software Foundation,' 'python.exe 3.14.11' $ROOTS_PSF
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
  Compare-Lines (Get-Content -Encoding UTF8 certs_before.txt) (CertState) $null $null 'хранилища сертификатов'   # rev7.4: любое изменение = СТОП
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
  trap { $m = 'СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', ''); if ('FiInput741' -as [type]) { $m += [FiInput741]::ReleaseAll() }; try { [System.IO.File]::AppendAllText($global:LOG, $m + "`r`n", [System.Text.UTF8Encoding]::new($false)) } catch { [System.Console]::WriteLine($m + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $global:LOG + ': ' + $_.Exception.Message + ']') }; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  Lock-Inputs                      # rev7.4.1: requirements-py314.lock и verify_locks.py закреплены до конца шага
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
  #     rev7.4.1: прямо перед запуском pip тот же файл lock (путь, номер файла, SHA-256 через удерживаемый дескриптор)
  Assert-Inputs 'pip dry-run'
  Run $vpy @pipargs --dry-run --report pip_dryrun_report.json --log pip_dryrun.log
  Assert-Inputs 'pip dry-run (после)'
  VL pip-report . pip_dryrun_report.json "--req=$REQ" "--py=$PYVER"
  VL log-hosts pip_dryrun.log pypi.org files.pythonhosted.org

  # 5.2 Установка теми же флагами (тоже без --no-deps)
  Assert-Inputs 'pip install'
  Run $vpy @pipargs --log pip_install.log
  Assert-Inputs 'pip install (после)'
  VL log-hosts pip_install.log pypi.org files.pythonhosted.org

  # 5.3 Обязательные условия успеха
  Run $vpy @pipbase check
  Assert-Inputs 'verify_locks.py venv-match'     # здесь verify_locks.py запускает python.exe из .venv
  Run $vpy -I -B verify_locks.py venv-match . "--req=$REQ" "--py=$PYVER" "--base=$PYTARGET"
  Run $vpy -I -B -c "import fastapi, starlette, uvicorn, pydantic, sqlalchemy, psycopg, alembic, httpx, websockets, numpy, pandas, pytest; print('imports ok')"
  $impl = RunOne $vpy -I -B -c "import psycopg; print(psycopg.pq.__impl__)"
  Need ($impl -eq 'binary') "psycopg.pq.__impl__ = $impl, ожидается binary"
  Unlock-Inputs
  Ok 5
}
```

## Шаг 6. npm: установка без скриптов

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { $m = 'СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', ''); if ('FiInput741' -as [type]) { $m += [FiInput741]::ReleaseAll() }; try { [System.IO.File]::AppendAllText($global:LOG, $m + "`r`n", [System.Text.UTF8Encoding]::new($false)) } catch { [System.Console]::WriteLine($m + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $global:LOG + ': ' + $_.Exception.Message + ']') }; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  Lock-Inputs                      # rev7.4.1: package.json, package-lock.json, verify_locks.py закреплены до конца шага
  Assert-NodeNpm                   # node.exe и все файлы npm те же, что проверены (запускается именно npm-cli.js)
  $nv = RunOne $NODEEXE --version
  Need ($nv -eq 'v24.24.0') "Node $nv, нужен v24.24.0"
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
  VL npm-config npm_config.json npm_config_ls.txt "--userconfig=$NPMUSER" "--globalconfig=$NPMGLOBAL" `
      '--project=D:\crypto_platform\.npmrc' '--cache=D:\crypto_platform\.npm-cache' "--builtin=$NPMBUILTIN"
  # Те же ключевые значения ещё раз, прямо у npm
  Need ((NpmOne config get strict-ssl @NPMBASE) -eq 'true') "strict-ssl не true"
  Need ((NpmOne config get ignore-scripts @NPMBASE) -eq 'true') "ignore-scripts не включён"
  Need ((NpmOne config get registry @NPMBASE) -eq 'https://registry.npmjs.org/') "registry не npmjs"
  Need ((NpmOne config get allow-git @NPMBASE) -eq 'none') "allow-git не none"
  # Состав node_modules зависит от версии npm: npm 10 ставит 59 пакетов, npm 11.16.0 и 11.21.3 ставят те же 56
  # (rev7.4: сверено npm ci по тому же lock, дерево и содержимое совпали). Проверка ниже повторяет правила npm 11,
  # поэтому нужен ровно 11.21.3 (npm из Node 24.24.0).
  $npmv = NpmOne --version @NPMBASE
  Need ($npmv -eq '11.21.3') "npm $npmv, проверка рассчитана на npm 11.21.3"

  # 6.1 Установка строго по package-lock.json; npm сверяет sha512 каждого архива; при расхождении
  #     package.json и lock npm ci останавливается и lock не меняет
  Assert-Inputs 'npm ci'           # rev7.4.1: package.json и package-lock.json те же байты прямо перед npm ci
  NpmRun ci @NPMBASE --ignore-scripts --strict-ssl=true --include=dev --include=optional --no-audit --no-fund --logs-dir .\npm-logs --registry=https://registry.npmjs.org/

  Assert-Inputs 'npm ci (после)'
  # 6.2 Проверки
  $logs = @(Get-ChildItem -LiteralPath .\npm-logs -Filter *.log)
  Need ($logs.Count -ge 1) "нет лога npm"
  foreach ($l in $logs) { VL log-hosts $l.FullName registry.npmjs.org }
  VL npm-tree . --os=win32 --cpu=x64 "--node=$($nv.TrimStart('v'))" `
      --require=@next/swc-win32-x64-msvc --require=@next/safe-image-optimization-win32-x64-msvc `
      --require=@tailwindcss/oxide-win32-x64-msvc --require=lightningcss-win32-x64-msvc --require=@img/sharp-win32-x64
  VL npm-scripts .
  NpmRun ls --all @NPMBASE
  NpmRun ls next postcss @NPMBASE               # next@16.5.2 со своим postcss@8.5.23; корневой postcss@8.5.34
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath package-lock.json).Hash.ToLower()
  Need ($h -eq 'b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d') "package-lock.json изменился: $h"
  Unlock-Inputs
  Ok 6
}
```

Что даёт и чего НЕ даёт `--ignore-scripts`. Флаг (и `ignore-scripts=true` в `.npmrc`) запрещает только запуск lifecycle-скриптов пакетов (`preinstall`/`install`/`postinstall` и т.п.) **во время установки**. Безопасность кода самих пакетов он не гарантирует: этот код выполнится позже, когда сервер или сборка Next.js его загрузят, и будет работать с правами пользователя. От подменённых архивов защищают `integrity` (sha512) в `package-lock.json` и сверка с registry в шаге 2, от известных уязвимостей частично помогает сверка с OSV; от вредоносной логики в честно опубликованной версии пакета не защищает ничто из этой инструкции. Отдельно: ни у одного пакета дерева нет `preinstall`/`install`/`postinstall` и `binding.gyp` (проверено по registry в шаге 2 и по установленным файлам в 6.2), поэтому отказ от скриптов ничего не ломает. Нативные части приходят готовыми бинарниками в пяти пакетах `win32-x64`, наличие каждого проверяется явно.

## Шаг 7. Снимок «после» и сравнение

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # Любая остановка (СТОП или ошибка PowerShell) пишется и в лог, затем блок прерывается
  trap { $m = 'СТОП: ' + ($_.Exception.Message -replace '^СТОП: ', ''); if ('FiInput741' -as [type]) { $m += [FiInput741]::ReleaseAll() }; try { [System.IO.File]::AppendAllText($global:LOG, $m + "`r`n", [System.Text.UTF8Encoding]::new($false)) } catch { [System.Console]::WriteLine($m + ' [ЖУРНАЛ НЕ ЗАПИСАН: ' + $global:LOG + ': ' + $_.Exception.Message + ']') }; break }
  Clear-ToolEnv; Assert-NetEnv     # перед каждым шагом: окружение окна не изменилось
  Lock-Inputs        # rev7.4.1
  $required = @(Get-Content -Encoding UTF8 snapshot_required.txt)
  $optArgs = @(Get-Content -Encoding UTF8 snapshot_optional.txt | ForEach-Object { "--optional=$_" })
  VL snapshot snapshot_after.json @required @optArgs '--exclude=D:\crypto_paper\data'
  VL diff snapshot_before.json snapshot_after.json      # любое отличие = СТОП
  Compare-Lines (Get-Content -Encoding UTF8 reg_before.txt) (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр/PATH'
  Compare-Lines (Get-Content -Encoding UTF8 products_before.txt) (ProductList) $PROD_ADD_OK $null 'список установленных программ'
  Compare-Lines (Get-Content -Encoding UTF8 certs_before.txt) (CertState) $null $null 'хранилища сертификатов'   # rev7.4: любое изменение = СТОП
  # npm с теми же настройками, что в шаге 3
  Assert-NodeNpm
  Compare-Lines (Get-Content -Encoding UTF8 npm_global_before.txt) (NpmOut ls -g --depth=0 @NPMRO) $null $null 'глобальные npm-пакеты'
  $norm = { param($x) @($x | ForEach-Object { ($_ -replace '\*', ' ' -replace '\s+', ' ').Trim() } | Where-Object { $_ }) }
  Compare-Lines (& $norm (Get-Content -Encoding UTF8 py_list_before.txt)) (& $norm (RunOut $PYL -0p)) ('^-V:3\.14 ' + [regex]::Escape($PYEXE) + '$') $null 'список Python у лаунчера'
  Assert-NpmByName    # по имени npm по-прежнему только официальные npm, npm.cmd, npm.ps1 из папки node.exe
  Unlock-Inputs
  Ok 7
}
```

Ожидаемое изменение в `py -0p`: появится строка `-V:3.14 …\Python314\python.exe` (старый лаунчер видит новую запись реестра). Следствие: голая команда `py` без версии начнёт запускать 3.14. Старый бот так не запускается: `start_bot.bat` и задача планировщика вызывают `.venv\Scripts\pythonw.exe` напрямую.

## Шаг 8. Результат

Прислать мне `install_log_*.txt`, `python_install.log*`, `pip_dryrun.log`, `pip_install.log`, `pip_dryrun_report.json`, `npm-logs\*.log`, `snapshot_*.json`, `reg_before.txt`. Установка закончена, только если в логе есть все строки `ШАГ 0: OK` … `ШАГ 7: OK`. Фаза 2 (код) начинается только после твоего отдельного «да».
