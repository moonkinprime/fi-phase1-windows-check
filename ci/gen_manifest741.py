#!/usr/bin/env python3
"""Генератор ci/manifest741.json (не часть инструкции; запускается в репозитории перед коммитом).

  python3 -I ci/gen_manifest741.py <корень репозитория>

Тесты R741: ID, режим, ожидание и текст остановки берутся из ci/rev741_tests.ps1, описание (функция, исходная
проблема, входное состояние, последовательность, представления реестра) из таблицы META ниже. SHA-256 файлов прогона
считается здесь. Для старых файлов тестов: SHA-256 и число WT-тестов в 9a70d48 (git show), причина изменения.
"""
import hashlib, json, os, re, subprocess, sys

BASE = '9a70d48'
FUNCS = {
 'REGRACE': 'FiReg74.SubKeysCore/Values/Tree (RegSubKeysRaw, RegSubKeysStrict, RegValuesStrict, RegTreeStrict, ProductList, Find-Python314)',
 'PY314-TYPE': 'FiReg74.StrictText / RegText / Py314Texts (Find-Python314 #2 Uninstall, #4 Installer\\Products; ProductList)',
 'ENV-RACE': 'FiReg74.EnvRaw (EnvRawLine, EnvRegStrict, RegState)',
 'INPUT-HASH': 'FiInput741 (Lock-Inputs, Assert-Inputs, Unlock-Inputs, VL) в блоках шагов 1,2,3,5,6,7',
 'CI-AUDIT': 'прогон CI (ci/manifest741.json, ci/harness72.ps1, ci/run_meta.txt)',
 'TESTFIX': 'тестовая обвязка: Verdict03_74 (ci/rev74_tests.ps1, REGRACE-03), Snap73 (ci/rev73_tests.ps1)',
 'P741': 'код 7.4 без изменений (ci/proof/INSTALL_CHECK.rev74.md)',
 'SEPNODE': 'Install-OwnNode, Assert-OwnNode, Set-StepPath, SharedNodeState, StreamSha (шаги 0, 1, 3, 7)',
 'OWNPY': 'Open-OwnPyZip, OwnPyEntries, OwnPyCheck, Install-OwnPython, Assert-OwnPyFiles, Assert-PyPath, Assert-VenvStart, Assert-OwnPython, Py314State, RegTextRaw (шаги 0, 1, 3, 4, 5, 7)',
}
PROB = {
 'REGRACE': 'дефект 1: подключ не проверялся на изменение во время чтения (смесь состояний, удалённое значение = «нет значения»); время записи ключа не меняется при правке в пределах ~2 мс',
 'PY314-TYPE': 'дефект 2: DisplayName/ProductName любого типа, REG_BINARY в строке становился числами «80 0 121 0 …» и молча «не Python»',
 'ENV-RACE': 'дефект 3: EnvRawLine открывал ключ дважды; ключа нет = ложное ABSENT; изменение между открытиями не видно',
 'INPUT-HASH': 'дефект 4: входные файлы проверялись в шаге 1 и использовались в шагах 2, 5, 6 без повторной проверки (TOCTOU); 7.4.3 AUDIT-004: неудачное закрытие дескриптора терялось',
 'CI-AUDIT': 'раздел 8: доказательства прогона должны сверяться машинно, без ручного пересказа',
 'TESTFIX': 'AUDIT-005: старые тесты падали на гонках реестра (REGRACE-03 принимал не все правильные остановки гонки, а проверка текста была нестрогой; Snap73 падал при исчезновении ключа во время снимка)',
 'SEPNODE': 'rev7.5 (выбор владельца 21.12 22:05): 7.4.3 требовала один Node 24.24.0 на весь ПК и остановилась бы на общем Node 24.18; своя копия не должна трогать общий Node',
 'OWNPY': 'rev7.6 (выбор владельца 22.12 17:39): на его ПК шаг 1 редакции 7.5 остановился на остатках чужого Python 3.14.6 и на записи Roblox с нулём в имени; своя копия Python внутри папки платформы не должна трогать ни их, ни реестр',
 'P741': 'доказательство, что исходная проблема была в 7.4 (тот же сценарий на коде 7.4)',
}
META = {
 'REGRACE-08': ('HKCU Uninstall 64/32, HKCU CLSID 32 (только 32-бит), запись DisplayName REG_SZ', 'штамп подключа -> правка DisplayName (точка SubKeys.child.stamped) -> чтение', '64, 32'),
 'REGRACE-09': ('HKCU Installer\\Products 64/32, CLSID 32, ProductName REG_SZ', 'штамп подключа -> правка ProductName -> чтение', '64, 32'),
 'REGRACE-10': ('HKCU Uninstall 64/32, CLSID 32, DisplayName REG_SZ', 'штамп подключа (или ключа для Values) -> удаление значения -> чтение', '64, 32'),
 'REGRACE-11': ('HKCU Uninstall, CLSID, ветка HKCU\\Software\\wt741tree', 'чтение значения -> правка (до повторного чтения / после чтения всех подключей / после обхода ветки) -> проверка', '64, 32'),
 'REGRACE-13': ('запись создана и правится сразу (без паузы, время записи ключа то же)', 'чтение -> правка в ту же миллисекунду -> повторное чтение байтов', '64'),
 'REGRACE-12': ('HKCU Uninstall wt741_ctl, HKCU\\Software\\Python, Path пользователя', 'рабочий FiReg74 и копия с точками внедрения без действий: тот же результат', '64'),
 'REGRACE-08M': ('HKLM Uninstall 64 и WOW6432Node (32)', 'как REGRACE-08 в HKLM', '64, 32'),
 'REGRACE-09M': ('HKLM SOFTWARE\\Classes\\Installer\\Products 64/32', 'как REGRACE-09 в HKLM', '64, 32'),
 'REGRACE-10M': ('HKLM Uninstall 64/32', 'как REGRACE-10 в HKLM', '64, 32'),
 'REGRACE-11M': ('HKLM Uninstall 64/32', 'правка после чтения всех подключей (повторный штамп и чтение тех же дескрипторов)', '64, 32'),
 'P741-01': ('HKCU Uninstall wt741_p74', '7.4 SubKeys: удаление / правка после открытия подключа -> без СТОП', '64'),
 'PY314-TYPE-01': ('DisplayName REG_SZ «Python 3.14.0 …»', 'запись -> Find-Python314 и ProductList', '64, 32'),
 'PY314-TYPE-02': ('DisplayName REG_EXPAND_SZ (текст и %WT741PY%)', 'запись -> Find-Python314 (как записано и после подстановки), ProductList', '64'),
 'PY314-TYPE-03': ('DisplayName REG_BINARY с текстом «Python 3.14.0»', 'запись -> Find-Python314, ProductList', '64, 32'),
 'PY314-TYPE-04': ('DisplayName REG_DWORD', 'запись -> Find-Python314, ProductList', '64, 32'),
 'PY314-TYPE-05': ('DisplayName REG_SZ нечётной длины; REG_SZ с 0 внутри', 'запись -> Find-Python314, ProductList (оба случая)', '64, 32'),
 'PY314-TYPE-06': ('ProductName: REG_BINARY, REG_DWORD, нечётная длина, 0 внутри, REG_MULTI_SZ; затем REG_SZ', 'каждый тип по очереди -> Find-Python314, ProductList', '64, 32'),
 'PY314-TYPE-07': ('нет DisplayName; DisplayName REG_EXPAND_SZ не Python; ключ Products без ProductName', 'запись -> Find-Python314, ProductList', '64, 32'),
 'PY314-TYPE-08': ('HKCU: Uninstall «Python 3.14.11 (64-bit)», Products «… Core Interpreter», PEP 514', 'запись -> Find-Python314', '64, 32'),
 'PY314-TYPE-08M': ('HKLM Uninstall 64 и отдельная 32 (WOW6432Node), HKLM Products', 'запись -> Find-Python314: каждая в своём представлении', '64, 32'),
 'PY314-TYPE-06M': ('HKLM 32 DisplayName REG_BINARY; HKLM ProductName REG_DWORD', 'запись -> Find-Python314, ProductList', '32, 64'),
 'P741-02': ('DisplayName REG_BINARY «Python 3.14.0»', '7.4 Find-Python314/ProductList -> нет находки, имя = «80 0 121 0 …»', '64'),
 'ENV-RACE-01': ('HKCU\\Environment удалён (байты сохранены и восстановлены); машина: копия функции с несуществующим ключом', 'EnvRawLine, EnvRegStrict, RegState -> СТОП «не найден»', '64'),
 'P741-03': ('HKCU\\Environment удалён', '7.4 EnvRawLine -> «ENV|User|Path|ABSENT»', '64'),
 'ENV-RACE-02': ('ключ есть, переменной WT741ENV нет (пользователь и машина)', 'EnvRawLine -> ABSENT, EnvRegStrict -> $null', '64'),
 'ENV-RACE-03': ('WT741ENV REG_SZ в HKCU\\Environment', 'штамп -> правка -> чтение; чтение -> правка -> проверка; RegState (правка другой переменной)', '64'),
 'ENV-RACE-04': ('WT741ENV REG_SZ в HKCU\\Environment', 'штамп -> удаление -> чтение; чтение -> удаление -> проверка', '64'),
 'ENV-RACE-03M': ('WT741ENV в Session Manager\\Environment', 'как ENV-RACE-03 для машины', '64'),
 'ENV-RACE-04M': ('WT741ENV в Session Manager\\Environment', 'как ENV-RACE-04 для машины', '64'),
 'ENV-RACE-05': ('WT741ENV REG_SZ «C:\\wt741 sz»', 'EnvRawLine, EnvRegStrict', '64'),
 'ENV-RACE-06': ('WT741ENV REG_EXPAND_SZ «%USERPROFILE%\\wt741»', 'EnvRawLine, EnvRegStrict (без раскрытия)', '64'),
 'ENV-RACE-07': ('REG_BINARY, тип 0x7741 нечётной длины, REG_SZ нечётной длины', 'EnvRawLine (точные байты), EnvRegStrict на REG_BINARY', '64'),
 'ENV-RACE-05M': ('машина: REG_SZ и REG_EXPAND_SZ «%SystemRoot%\\wt741»', 'EnvRawLine, EnvRegStrict', '64'),
 'ENV-RACE-08': ('16 переменных снимка без изменений', 'два чтения подряд, копия с точками, RegState два раза', '64'),
 'INPUT-HASH-01': ('копия 4 файлов в D:\\wt\\ih_01, шаг 5', 'Lock-Inputs -> venv -> (вставка: попытки другого процесса, обход: дописан пробел в requirements) -> Assert-Inputs «pip dry-run»', 'нет'),
 'INPUT-HASH-01b': ('requirements изменён до начала шага 5 (между шагами файлы не держатся)', 'шаг 5 -> Lock-Inputs', 'нет'),
 'INPUT-HASH-02': ('шаг 5 в D:\\wt\\ih_02', 'настоящий pip dry-run -> (вставка: обход, байт заменён, длина та же) -> Assert-Inputs «pip install»', 'нет'),
 'INPUT-HASH-03': ('шаг 6 в D:\\crypto_platform (пути .npmrc шага абсолютные)', 'Lock-Inputs -> Assert-NodeNpm -> npm config -> (вставка: обход package-lock) -> Assert-Inputs «npm ci»; файл восстановлен', 'нет'),
 'INPUT-HASH-04': ('шаг 2 в D:\\wt\\ih_04', 'VL locks -> (вставка: обход verify_locks.py) -> VL registry', 'нет'),
 'INPUT-HASH-05': ('папка = junction; вторая жёсткая ссылка заранее; жёсткая ссылка создана во время шага', 'шаг 2 в каждом случае', 'нет'),
 'INPUT-HASH-05S': ('package.json = symlink заранее; подменён на symlink во время шага (обход)', 'шаг 2', 'нет'),
 'INPUT-HASH-06': ('шаг 2 в чистой папке, без изменений', 'шаг 2 целиком до «ШАГ 2: OK»', 'нет'),
 'INPUT-HASH-07': ('лог основного прогона до «ШАГ 7: OK»', 'разбор: закрепление/освобождение по шагам, проверка перед каждым verify_locks.py, pip, npm ci', 'нет'),
 'INPUT-HASH-08': ('результаты дочернего powershell.exe из INPUT-HASH-01..06', 'запись, дописывание, обрезка, удаление, переименование файлов и папки во время шага', 'нет'),
 'INPUT-HASH-09': ('копия 4 файлов в D:\\wt\\ih_09; D:\\crypto_platform после основного прогона', 'Lock-Inputs, Assert-Inputs, Unlock-Inputs, VL locks; NpmPrefix (Assert-NodeNpm -> VL npm-self -> npm-prefix.js)', 'нет'),
 'INPUT-HASH-10': ('копии 4 файлов в D:\\wt\\ih_10a/b/d/e; у одного удерживаемого файла дескриптор подменён недействительным (0x7FFFFFF4), настоящий закрывает тест', 'a) шаг 2 -> остановка -> trap ReleaseAll; b) Lock-Inputs в том же окне; c) ReleaseAll и Unlock ещё раз; d) Lock -> Unlock-Inputs; e) после очистки списка (новое окно) Lock/Unlock', 'нет'),
 'TESTFIX-01': ('26 заданных текстов остановки: 5 правильных (3 настоящих из прогонов №49, №50 и win11 №19), 21 неправильный (в том числе «во время чтения» вместе с кодом 5)', 'Verdict03_74 -> принята (какой вид) / неожиданная', 'нет'),
 'TESTFIX-03': ('HKCU\\Software\\wt74race: подключ удаляется до открытия, до RegQueryInfoKey, до чтения значения', 'настоящие FiReg74.OpenChild/Stamp/Raw + RegFail -> Verdict03_74', 'удаление подключа'),
 'TESTFIX-02': ('подставной объект вместо $HKCU73: GetValueKind или GetValueNames бросает IOException код 2 / 1018 / 259 / 0x80070002 / 0x80070103 / код 5 или UnauthorizedAccessException N раз', 'Snap73 -> результат или исключение, число открытий ключа', 'нет'),
 'TESTFIX-04': ('40 вложенных тестов с заданным исходом, их строки собираются в список', 'настоящая функция WT: чья остановка (Need теста, «тест: …», throw и ошибка .NET в тесте и через Invoke-Expression, Need, Invoke-Checked и Compare-Lines инструкции, поддельные функции с этими именами) и где причина (текст ошибки, строки лога самой функции, чужие строки лога, строка запуска, не задана) -> PASS/FAIL', 'нет'),
 'SEPNODE-01': ('лог основного прогона до «ШАГ 7: OK»', 'разбор: строки об архиве, распаковке, подписи node.exe; каждый запуск node', 'нет'),
 'SEPNODE-02': ('архив и папка своей копии после основного прогона', 'Python zipfile + SHA-256: архив против диска', 'нет'),
 'SEPNODE-03': ('snapshot_required/optional.txt, snapshot_before.json, shared_node_before.txt основного прогона', 'сверка с папкой общего Node 24.18.1 и %APPDATA%\\npm на диске', 'нет'),
 'SEPNODE-04': ('исходный PATH окна, общий Node 24.18.1 первым', 'шаг 0 редакции 7.4.3 и шаг 0 редакции 7.5 в новых окнах powershell.exe -NoProfile', 'нет'),
 'SEPNODE-05': ('PATH: 3 папки с node.exe/npm.cmd/node.bat (одна в кавычках, одна дважды), System32, обычная папка, несуществующая, пустая часть', 'Set-StepPath -> cmd.exe node, where.exe, Get-Command', 'нет'),
 'SEPNODE-06': ('PATH с двумя общими Node', 'Set-StepPath два раза подряд в одном окне', 'нет'),
 'SEPNODE-06b': ('PATH с общим Node', 'Set-StepPath -> дописана папка в PATH -> Set-StepPath', 'нет'),
 'SEPNODE-07': ('папка в PATH с запретом чтения (дважды, второй раз в кавычках), в ней node.exe и wt76only.exe', 'запуск wt76only.exe по имени -> Set-StepPath -> снова запуск, лог, node --version', 'нет'),
 'SEPNODE-07b': ('в PATH junction в никуда; файл вместо папки', 'Set-StepPath', 'нет'),
 'SEPNODE-08': ('PATH без node и npm', 'Set-StepPath, SharedNodeState, сборка обязательных путей', 'нет'),
 'SEPNODE-09': ('официальный архив с изменённым байтом; без последнего байта; страница HTML', 'копия Install-OwnNode (скачивание заменено копированием файла)', 'нет'),
 'SEPNODE-10': ('12 архивов: 4 обычных файла и 1 запись с опасным именем (SHA-256 подставлен)', 'копия Install-OwnNode -> остановка -> поиск файлов вне папки', 'нет'),
 'SEPNODE-11': ('маленький правильный архив', 'распаковка -> (вставка: лишний файл / изменён / удалён) -> сверка диска с архивом', 'нет'),
 'SEPNODE-12': ('файл архива или папка своей копии уже есть', 'копия Install-OwnNode', 'нет'),
 'SEPNODE-13': ('маленький правильный архив', 'после SHA-256: попытки записи, удаления, переименования; отдельно: архив открыт на запись до закрепления', 'нет'),
 'SEPNODE-14': ('маленький правильный архив', 'копия Install-OwnNode без вмешательства', 'нет'),
 'SEPNODE-15': ('подставной общий Node D:\\wt\\shared75 (node.exe 24.18.1) и глобальный пакет wt-global', 'шаг 3 -> дописан байт в файл -> шаг 7 (три файла по очереди) -> откат -> шаг 7', 'нет'),
 'SEPNODE-16': ('подставной общий Node D:\\wt\\shared75b', 'SharedNodeState -> замена node.exe / новый npm.ps1 / папка убрана -> Compare-Lines, как в шаге 7', 'нет'),
 'SEPNODE-17': ('папка PATH с npm.cmd и python3.14t.exe', 'Set-StepPath -> Find-Python314', 'нет'),
 'SEPNODE-18': ('текст 8 блоков инструкции', 'поиск команд установки в систему и адресов nodejs.org', 'нет'),
 'SEPNODE-19': ('состояние после всех тестов', 'Assert-OwnNode, Assert-NodeNpm, число файлов', 'нет'),
 'SEPNODE-20': ('маленький правильный архив; папка bin, папка всей копии и лишняя пустая папка подменяются ссылкой (junction)', 'распаковка -> (вставка: junction наружу) -> сверка пути по дескриптору до записи / проверка дерева на ссылки', 'нет'),
 'SEPNODE-21': ('маленький правильный архив; открытый на запись npm-cli.js; папки bin, node_modules, папка копии и папка над ней; контрольные папки без открытых файлов', 'сверка пути по дескриптору -> (вставка: MoveFileExW и FileRenameInfoEx POSIX) -> запись содержимого', 'нет'),
 'OWNPY-01': ('лог основного прогона до «ШАГ 7: OK»', 'разбор: строки о пакете, распаковке, подписях, sys.path; каждый запуск python', 'нет'),
 'OWNPY-02': ('пакет и папка своей копии после основного прогона', 'Python 3.12 zipfile + SHA-256: пакет против диска', 'нет'),
 'OWNPY-03': ('официальный пакет с изменённым байтом; без последнего байта; с лишним байтом; страница HTML', 'копия Install-OwnPython (скачивание заменено копированием файла)', 'нет'),
 'OWNPY-04': ('17 пакетов: 8 обычных записей и 1 с опасным именем (SHA-256 подставлен)', 'копия Install-OwnPython -> остановка или пропуск -> поиск файлов вне папки', 'нет'),
 'OWNPY-05': ('маленький правильный пакет', 'распаковка -> (вставка: лишний файл / .pyc / изменён / удалён / ссылка / папка подменена junction) -> сверка', 'нет'),
 'OWNPY-06': ('файл пакета или папка своей копии уже есть', 'копия Install-OwnPython', 'нет'),
 'OWNPY-07': ('маленький правильный пакет', 'конец распаковки: попытки записи, удаления, переименования; отдельно: пакет открыт на запись до закрепления', 'нет'),
 'OWNPY-08': ('маленький правильный пакет', 'копия Install-OwnPython без вмешательства', 'нет'),
 'OWNPY-09': ('своя маленькая копия после распаковки', 'изменение (14 видов, в том числе кеш .pyc своих файлов и пустая папка) -> Assert-OwnPyFiles -> откат', 'нет'),
 'OWNPY-10': ('HKCU\\Software\\Python\\PythonCore\\3.14\\PythonPath\\wt76 = папка с colorsys.py и sitecustomize.py; Modules\\wtmod76', 'настоящие python.exe своей копии и .venv с ключом и без -> Assert-PyPath, Assert-OwnPython', '64'),
 'OWNPY-11': ('папка шага 3 из SEPNODE-15; папка %LOCALAPPDATA%\\Programs\\Python\\Python314', 'создана -> шаг 7 целиком; есть/исчезла -> строка сравнения шагов 4 и 7', 'нет'),
 'OWNPY-12': ('HKCU Uninstall wt741t_12, DisplayName REG_SZ с нулём внутри', 'ProductList и Py314State до -> бит / тип / длина / удаление -> Compare-Lines', '64'),
 'OWNPY-13': ('текст 8 блоков инструкции', 'поиск команд установки, адресов, скачиваний и вызовов py', 'нет'),
 'OWNPY-15': ('пустая папка как текущая; ensurepip.py в папке новой venv', 'Assert-PyPath; настоящий python.exe своей копии -m venv без PYTHONSAFEPATH и с ним; текст шага 5', 'нет'),
 'OWNPY-16': ('venv из OWNPY-15; настоящая .venv после основного прогона', '.pth / sitecustomize / usercustomize в двух папках, python._pth в Scripts, pyvenv.cfg (4 вида), python.exe -> Assert-VenvStart -> старт python -I -> откат; текст шага 5', 'нет'),
 'OWNPY-14': ('состояние после всех тестов', 'Assert-OwnPython, Assert-OwnPyFiles, py -0p, реестр', 'нет'),
 'CI-AUDIT-01': ('файлы репозитория на машине прогона', 'SHA-256 каждого файла манифеста', 'нет'),
 'CI-AUDIT-02': ('ci/rev741_tests.ps1, REQ741_* харнесса', 'ID в исходнике = манифест = обязательные', 'нет'),
 'CI-AUDIT-03': ('ci/run_meta.txt', 'коммит, workflow, номер прогона', 'нет'),
 'CI-AUDIT-04': ('старые файлы тестов', 'число WT не меньше, чем в 9a70d48; изменённые = перечисленные с причиной', 'нет'),
}
LEGACY_REASON = {
 'ci/isolation_tests.ps1': 'rev7.6: своя копия Python обязана остаться без кеша .pyc, поэтому те же команды запускаются с -B, а venv теста с PYTHONDONTWRITEBYTECODE (как в шаге 5); тесты, их условия и ожидания те же; P1, N1: ожидаемую остановку тест бросает сам (throw вместо Need); P4 строже: засчитывается только обращение к чужому адресу или чужая папка (раньше любая ошибка pip); P1, P4, P5, N1: задана ожидаемая причина (AUDIT-010)',
 'ci/fault_tests.ps1': 'F2: шаг 2 теперь останавливается раньше, на SHA-256 входного package-lock (Lock-Inputs); ожидание то же (СТОП); проверка verify_locks.py на чужой адрес сохранена новым тестом F2v; rev7.6: в F2v trap берётся из самого блока шага 2, а не из копии в тесте; rev7.5: F0 и F0b проверяют чужой node.exe на месте своей копии и чужой npm.cmd первым в PATH окна через Assert-OwnNode (шаг 1), ожидание то же (СТОП); первый в PATH чужой node.exe теперь убирается из окна, это проверяет SEPNODE-05; rev7.6: F4 и F4b: установщика Python нет, второй запуск шага 4 останавливается на уже существующей своей копии и не меняет в ней ни байта (раньше: на следах установленного Python 3.14, установщик не запускался); F3: задана ожидаемая причина, перед ним возвращаются и двоичные настройки прокси: раньше тест останавливался на остатке прокси от F2b, и это засчитывалось (AUDIT-010)',
 'ci/rev7_tests.ps1': 'фрагмент шага 1 для тестов prefix заканчивается перед новой строкой Unlock-Inputs (вне шага файлы не закреплены); код фрагмента тот же; rev7.5: обёртки npm проверяет функция Assert-OwnNode (раньше тот же код был фрагментом шага 0), подмены и ожидаемые остановки A1-A7, C4 те же; rev7.6: D7: задана ожидаемая причина остановки (AUDIT-010)',
 'ci/rev71_tests.ps1': 'rev7.5: фрагмент N0-N16 = таблица NPMWRAP и Assert-NpmByName из шага 0 плюс вызов (в 7.4.3 вызов стоял в шаге 0); S6 ждёт 16 запусков npm (в шаге 3 добавлен prefix общего Node); G4: шаг 0 больше не запускает node.exe, поэтому запуск добавлен сразу после блока; подмены и ожидания те же; N8, N9 теперь выполняются и у обычного пользователя',
 'ci/selftest72.ps1': 'rev7.5: искусственный правильный лог для S6 содержит 16 запусков npm вместо 15 (S6 ждёт 16)',
 'ci/common.ps1': 'rev7.5: Tree-Digest (независимый отпечаток папки) и запоминание папки общего Node; rev7.6: Set-/Get-/Clear-PcQuirks (особенности ПК владельца для основного прогона); остальное без изменений',
 'ci/win_tests.ps1': 'rev7.6: установщика Python нет, поэтому те же два теста подмены выполняются на python.exe своей копии (байт изменён -> подпись не Valid) и на пакете (байт изменён -> Open-OwnPyZip СТОП по SHA-256); откат теста ветки PythonCore\\3.13 убирает и пустые родительские ключи, если их раньше не было (ветку пользователя создавал установщик 3.14); два названия тестов реестра уточнены, условия те же; функция WT строже (AUDIT-010, №63; проверяет TESTFIX-04): провал проверки самого теста, остановка по другой причине и незаданная причина больше не засчитываются как ожидаемая остановка; причина ищется в тексте ошибки, а в логе только для «-> код N» и «см. строки выше» и только в строках, которые написала сама остановившаяся функция (LogW на время теста обёрнута и запоминает, кто её вызвал); 15 тестам, где причина не была задана, она задана; тест подписи бросает СТОП сам (throw)',
 'ci/rev72_tests.ps1': 'rev7.6: F7-F9 проверяют ту же папку PATH через сравнение следов шага 4 (отдельной проверки python3.14 в PATH после установщика больше нет): перестала читаться -> СТОП, появился python3.14.exe -> СТОП, без изменений -> OK; F4 и P6: папку с остатком Python314 создаёт сам тест (раньше её оставлял установщик); F16: только текст (Python 3.14 в систему больше не ставится), условие то же',
 'ci/nonadmin_setup.ps1': 'rev7.5: только предел ожидания прогона пользователя в VM Windows 11 (12/110 мин вместо 4/40); на Server 4/40 как раньше; условия тестов не менялись; rev7.6: администратор VM создаёт остатки Python 3.14 как на ПК владельца до прогона пользователя',
 'ci/hostile.ps1': 'rev7.5: общему Node на VM добавлен встроенный npmrc как после MSI (prefix=${APPDATA}\\npm); остальное без изменений',
 'ci/harness72.ps1': 'добавлены обязательные R741 (REQ741_ALL/ADMIN, MIN_TAG R741; в 7.4.3 INPUT-HASH-10, минимум 50/40) и тег R741 в итог; rev7.5: группа SEPNODE, минимум CI 9 и R741 74/64, N8 и N9 обязательны и обычному пользователю; rev7.6: группа OWNPY, SEPNODE-07b и TESTFIX-04, минимум CI 12 и R741 93/83; остальные списки и правила без изменений',
 'ci/all.ps1': 'добавлен файл rev741_tests.ps1 в конец списка тестов; rev7.5: проверка CI, что общий Node 24.18.1 и глобальные npm-пакеты не изменились ни на байт; rev7.6: основной прогон идёт с особенностями ПК владельца (остатки Python 3.14.6, имя Roblox с нулём, закрытая папка в PATH), три новые проверки CI, две новые враждебные переменные PYTHON*; системные настройки теперь не должны измениться совсем (раньше разрешались записи Python 3.14.11)',
 'ci/rev73_tests.ps1': 'rev7.4.4 (AUDIT-005): Snap73 повторяет снимок (не больше 5 раз), если ключ/значение исчезли во время снимка (IOException код 2/1018); другие ошибки как раньше; сами тесты и ожидания не менялись (сбой: windows-check №49, попытка 2, W3); rev7.6: то же для кода 259 «данных больше нет» (№63, W3); NetStop73 ищет источники как обычный текст: раньше [DefaultConnectionSettings] читался как набор букв, источник не находился, а W1, W2, W5, W6 всё равно засчитывались (см. WT в ci/win_tests.ps1)',
 'ci/rev74_tests.ps1': 'rev7.4.4 (AUDIT-005): REGRACE-03 принимает только полные тексты правильных остановок этой гонки, включая код 1018 (Verdict03_74, тесты TESTFIX-01 и TESTFIX-03); любая другая остановка и отсутствие остановки = FAIL; остальные тесты не менялись (сбой: windows-check №49, попытка 1); rev7.6: SNAPSHOT-05 хранит образец подделываемой строки у себя, потому что в инструкции разрешённых строк больше нет (PROD_ADD_OK = $null); условие то же; NODE-05 бросает СТОП сам (throw вместо Need) из-за более строгой функции WT, условие то же',
}
LEGACY = ['ci/win_tests.ps1', 'ci/isolation_tests.ps1', 'ci/fault_tests.ps1', 'ci/rev7_tests.ps1', 'ci/rev71_tests.ps1', 'ci/rev72_tests.ps1',
          'ci/rev73_tests.ps1', 'ci/rev74_tests.ps1', 'ci/selftest72.ps1', 'ci/harness72.ps1', 'ci/all.ps1', 'ci/common.ps1', 'ci/py314_scenarios.ps1',
          'ci/nonadmin_setup.ps1', 'ci/nonadmin_run.ps1', 'ci/prepare_base.ps1', 'ci/hostile.ps1', 'ci/check_manifest74.py', 'ci/manifest74.json']
FILES = ['payload/INSTALL_CHECK.md', 'payload/requirements-py314.lock', 'payload/package.json', 'payload/package-lock.json', 'payload/verify_locks.py',
         'ci/rev741_tests.ps1', 'ci/check_manifest741.py', 'ci/gen_manifest741.py', 'ci/proof/INSTALL_CHECK.rev74.md',
         'ci/proof/INSTALL_CHECK.rev743.md'] + LEGACY
WT_RE = re.compile(r"(?m)^\s*WT ['\"]")


def sha(b): return hashlib.sha256(b).hexdigest()


def main(root):
    src = open(os.path.join(root, 'ci', 'rev741_tests.ps1'), encoding='utf-8-sig').read()
    har = open(os.path.join(root, 'ci', 'harness72.ps1'), encoding='utf-8-sig').read()
    def req(name):
        mm = re.search(r'\$global:%s = @\(([^)]*)\)' % name, har)
        return re.findall(r"'([^']+)'", mm.group(1))
    adm = set(req('REQ741_ADMIN'))
    tests = []
    for mm in re.finditer(r"(?m)^\s*WT ['\"]([A-Za-z0-9]+(?:-[A-Za-z0-9]+)+) ([^'\"]*)['\"]", src):
        tid, title = mm.group(1), mm.group(2)
        end = re.compile(r"\} \$(true|false) '([^']*)' 'R741'").search(src, mm.end())
        grp = 'P741' if tid.startswith('P741') else re.sub(r'-[0-9]+[A-Za-z]?$', '', tid)
        inp, seq, views = META[tid]
        tests.append({'id': tid, 'group': grp, 'mode': 'admin' if tid in adm else 'all', 'expect': 'STOP' if end.group(1) == 'true' else 'OK',
                      'stop_text': end.group(2), 'title': title.strip(), 'function': FUNCS[grp], 'problem': PROB[grp], 'input': inp,
                      'sequence': seq, 'views': views, 'rights': 'администратор' if tid in adm else 'обычный пользователь и администратор',
                      'os': 'Windows 11, Windows Server 2025', 'file': 'ci/rev741_tests.ps1'})
    files = {p: sha(open(os.path.join(root, p), 'rb').read()) for p in FILES}
    legacy = {}
    for p in LEGACY:
        old = subprocess.run(['git', '-C', root, 'show', '%s:%s' % (BASE, p)], capture_output=True, check=True).stdout
        legacy[p] = {'sha74': sha(old), 'wt74': len(WT_RE.findall(old.decode('utf-8-sig'))), 'reason': LEGACY_REASON.get(p, '')}
    m = {'schema': 'fi-phase1-manifest/1', 'revision': '7.6', 'base_commit': BASE, 'instruction': 'payload/INSTALL_CHECK.md',
         'proof_previous': 'ci/proof/INSTALL_CHECK.rev74.md',
         'status_rule': 'MISSING или SKIP обязательного теста = FAIL; тест только для администратора в прогоне обычного пользователя = N/A',
         'runs_required': [{'os': 'Windows 11', 'mode': 'admin'}, {'os': 'Windows 11', 'mode': 'nonadmin'},
                           {'os': 'Windows Server 2025', 'mode': 'admin'}, {'os': 'Windows Server 2025', 'mode': 'nonadmin'}],
         'groups_required': ['REGRACE', 'PY314-TYPE', 'ENV-RACE', 'INPUT-HASH', 'CI-AUDIT', 'P741', 'TESTFIX', 'SEPNODE', 'OWNPY'],
         'files': files, 'legacy': legacy, 'tests': tests}
    with open(os.path.join(root, 'ci', 'manifest741.json'), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(m, f, ensure_ascii=False, indent=1); f.write('\n')
    print('manifest741: тестов %d (all %d, admin %d), файлов %d, старых файлов %d (изменены: %s)' % (
        len(tests), sum(t['mode'] == 'all' for t in tests), sum(t['mode'] == 'admin' for t in tests), len(files), len(legacy),
        ', '.join(p for p, v in legacy.items() if v['reason'])))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
