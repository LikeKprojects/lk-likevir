(function () {
  "use strict";

  var MAX_BYTES = 128 * 1024 * 1024;
  var MAX_TEXT = 400000;
  var EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

  var drop = document.getElementById("drop");
  var input = document.getElementById("file");
  var results = document.getElementById("results");
  var statusEl = document.getElementById("status");
  var statusText = document.getElementById("status-text");
  var summaryEl = document.getElementById("summary");
  var historyEl = document.getElementById("history");
  var historyList = document.getElementById("history-list");
  var exportBtn = document.getElementById("export");
  var clearBtn = document.getElementById("clear");
  var linkInput = document.getElementById("link-input");
  var linkCheck = document.getElementById("link-check");
  var textInput = document.getElementById("text-input");
  var textCheck = document.getElementById("text-check");

  if (!drop || !results) return;

  var EXEC_EXT = ["exe", "scr", "com", "pif", "dll", "sys", "msi", "cpl", "jar", "apk", "app"];
  var SCRIPT_EXT = ["js", "mjs", "vbs", "vbe", "ps1", "bat", "cmd", "hta", "wsf", "reg", "sh", "py"];
  var DOC_EXT = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv",
                 "jpg", "jpeg", "png", "gif", "webp", "bmp", "svg",
                 "mp3", "mp4", "avi", "mkv", "mov", "wav"];
  var ZIP_EXEC = [".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".hta", ".lnk"];

  var SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "clck.ru", "vk.cc",
                    "ow.ly", "buff.ly", "cutt.ly", "rebrand.ly", "s.id", "u.to", "rb.gy", "shorte.st"];
  var BAD_ZONES = ["tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "work", "click", "country",
                   "stream", "download", "loan", "men", "review", "bid", "win", "cam", "buzz",
                   "rest", "quest", "monster", "sbs", "cfd", "icu", "gdn"];
  var BAIT_WORDS = ["login", "signin", "verify", "secure", "account", "update", "wallet",
                    "confirm", "password", "auth", "support", "bonus", "prize"];

  var TOTAL = 0;

  /* ---------- helpers ---------- */

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function ext(name) {
    var m = /\.([a-z0-9]+)$/i.exec(name || "");
    return m ? m[1].toLowerCase() : "";
  }

  function prevExt(name) {
    var parts = (name || "").split(".");
    return parts.length > 2 ? parts[parts.length - 2].toLowerCase() : "";
  }

  function fmtSize(n) {
    if (n < 1024) return n + " Б";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1).replace(".", ",") + " КБ";
    return (n / 1024 / 1024).toFixed(2).replace(".", ",") + " МБ";
  }

  function toHex(buffer) {
    var bytes = new Uint8Array(buffer);
    var out = "";
    for (var i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
    return out;
  }

  function sha256(buffer) {
    if (!window.crypto || !window.crypto.subtle) return Promise.resolve(null);
    return window.crypto.subtle.digest("SHA-256", buffer).then(toHex).catch(function () { return null; });
  }

  function startsWith(bytes, sig, offset) {
    offset = offset || 0;
    if (bytes.length < offset + sig.length) return false;
    for (var i = 0; i < sig.length; i++) if (bytes[offset + i] !== sig[i]) return false;
    return true;
  }

  function detectType(bytes) {
    if (startsWith(bytes, [0x4d, 0x5a])) return { kind: "pe", label: "Исполняемый файл Windows (PE)" };
    if (startsWith(bytes, [0x7f, 0x45, 0x4c, 0x46])) return { kind: "elf", label: "Исполняемый файл Linux (ELF)" };
    if (startsWith(bytes, [0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return { kind: "ole", label: "Документ Office старого формата (OLE)" };
    if (startsWith(bytes, [0x50, 0x4b, 0x03, 0x04]) || startsWith(bytes, [0x50, 0x4b, 0x05, 0x06])) return { kind: "zip", label: "ZIP-архив или документ OOXML" };
    if (startsWith(bytes, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) return { kind: "rar", label: "Архив RAR" };
    if (startsWith(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { kind: "7z", label: "Архив 7-Zip" };
    if (startsWith(bytes, [0x25, 0x50, 0x44, 0x46])) return { kind: "pdf", label: "Документ PDF" };
    if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47])) return { kind: "png", label: "Изображение PNG" };
    if (startsWith(bytes, [0xff, 0xd8, 0xff])) return { kind: "jpeg", label: "Изображение JPEG" };
    if (startsWith(bytes, [0x47, 0x49, 0x46, 0x38])) return { kind: "gif", label: "Изображение GIF" };
    if (startsWith(bytes, [0x1f, 0x8b])) return { kind: "gzip", label: "Архив GZIP" };
    if (startsWith(bytes, [0x4d, 0x53, 0x43, 0x46])) return { kind: "cab", label: "Архив CAB" };
    if (startsWith(bytes, [0x7b, 0x5c, 0x72, 0x74, 0x66])) return { kind: "rtf", label: "Документ RTF" };
    if (startsWith(bytes, [0x49, 0x44, 0x33])) return { kind: "mp3", label: "Аудио MP3" };
    if (startsWith(bytes, [0x66, 0x74, 0x79, 0x70], 4)) return { kind: "mp4", label: "Видео MP4 / MOV" };
    if (startsWith(bytes, [0xef, 0xbb, 0xbf])) return { kind: "text", label: "Текстовый файл (UTF-8)" };

    var sample = bytes.subarray(0, Math.min(bytes.length, 512));
    if (sample.length) {
      var printable = 0;
      for (var i = 0; i < sample.length; i++) {
        var c = sample[i];
        if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c >= 192) printable++;
      }
      if (printable / sample.length > 0.9) return { kind: "text", label: "Текстовый файл" };
    }
    return { kind: "unknown", label: "Формат не распознан" };
  }

  function zipEntries(buffer) {
    try {
      var u8 = new Uint8Array(buffer);
      var dv = new DataView(buffer);
      var len = u8.length;
      if (len < 22) return [];

      var scan = Math.min(len, 66000);
      var eocd = -1;
      for (var i = len - 22; i >= len - scan && i >= 0; i--) {
        if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
      }
      if (eocd < 0) return [];

      var count = dv.getUint16(eocd + 10, true);
      var off = dv.getUint32(eocd + 16, true);
      if (count > 20000 || off >= len) return [];

      var names = [];
      var dec = new TextDecoder("utf-8");
      for (var n = 0; n < count; n++) {
        if (off + 46 > len) break;
        if (dv.getUint32(off, true) !== 0x02014b50) break;
        var nlen = dv.getUint16(off + 28, true);
        var elen = dv.getUint16(off + 30, true);
        var clen = dv.getUint16(off + 32, true);
        if (off + 46 + nlen > len) break;
        names.push(dec.decode(u8.subarray(off + 46, off + 46 + nlen)));
        off += 46 + nlen + elen + clen;
      }
      return names;
    } catch (e) {
      return [];
    }
  }

  function verdictOf(checks) {
    var bad = 0, warn = 0;
    for (var i = 0; i < checks.length; i++) {
      if (checks[i].status === "bad") bad++;
      else if (checks[i].status === "warn") warn++;
    }
    return bad ? "danger" : (warn ? "suspicious" : "clean");
  }

  /* ---------- файлы ---------- */

  function analyzeFile(file) {
    var checks = [];
    var name = file.name || "";
    var e = ext(name);
    var pe = prevExt(name);

    return file.arrayBuffer().then(function (buffer) {
      var bytes = new Uint8Array(buffer);
      var type = detectType(bytes);
      var head = new TextDecoder("latin1").decode(bytes.subarray(0, Math.min(bytes.length, 512)));

      return sha256(buffer).then(function (hash) {
        if (head.indexOf(EICAR) !== -1) {
          checks.push({
            status: "bad",
            label: "Сигнатура тестового вируса EICAR",
            detail: "Содержимое совпадает с эталонным тестовым файлом, который используется для проверки антивирусов. Он безвреден, но ваш антивирус обязан на него реагировать."
          });
        }

        checks.push({
          status: type.kind === "unknown" ? "info" : "ok",
          label: "Определён тип по сигнатуре",
          detail: type.label
        });

        var mismatch = (type.kind === "pe" || type.kind === "elf") && DOC_EXT.indexOf(e) !== -1;
        if (mismatch) {
          checks.push({
            status: "bad",
            label: "Расширение не соответствует содержимому",
            detail: "Файл назван как «." + e + "», но внутри исполняемый код. Это классическая схема маскировки."
          });
        } else if (type.kind === "pe" && EXEC_EXT.indexOf(e) === -1) {
          checks.push({
            status: "warn",
            label: "Исполняемый файл с необычным расширением",
            detail: "Внутри PE-файл, а расширение «." + (e || "нет") + "». Запускайте только если понимаете, откуда он."
          });
        }

        if (EXEC_EXT.indexOf(e) !== -1) {
          checks.push({
            status: "info",
            label: "Исполняемый файл",
            detail: "Файлы такого типа могут менять систему. Проверка не подтверждает их безопасность — источник важнее любого сканера."
          });
        }

        if (SCRIPT_EXT.indexOf(e) !== -1) {
          checks.push({
            status: "warn",
            label: "Скрипт",
            detail: "Скрипты выполняют команды при запуске. Многие из них легитимны, но именно так часто распространяется вредоносный код."
          });
        }

        if (/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp4|mp3|zip|rar)\.(exe|scr|bat|cmd|js|vbs|com|pif|hta|jar|msi)$/i.test(name)) {
          checks.push({
            status: "bad",
            label: "Двойное расширение в имени",
            detail: "Имя вида «документ.pdf.exe» рассчитано на то, что пользователь увидит только первую часть."
          });
        } else if (DOC_EXT.indexOf(pe) !== -1 && ["exe", "scr", "bat", "cmd", "js", "vbs", "hta"].indexOf(e) !== -1) {
          checks.push({
            status: "bad",
            label: "Двойное расширение в имени",
            detail: "Файл маскируется под «." + pe + "», но фактически это «." + e + "»."
          });
        }

        if (/[\u202a-\u202e\u2066-\u2069\u0000-\u001f]/.test(name)) {
          checks.push({
            status: "bad",
            label: "Скрытые символы в имени файла",
            detail: "В имени есть управляющие или реверсивные символы Unicode. Так имя визуально переворачивают, чтобы «exe» выглядел как «txt»."
          });
        }

        if (type.kind === "zip") {
          var entries = zipEntries(buffer);
          var lower = entries.map(function (x) { return x.toLowerCase(); });
          var macros = lower.some(function (x) { return x.indexOf("vbaproject.bin") !== -1; });
          var executables = lower.filter(function (x) {
            return ZIP_EXEC.some(function (s) { return x.slice(-s.length) === s; });
          });
          var isOffice = lower.some(function (x) {
            return x.indexOf("[content_types].xml") !== -1 || x.indexOf("word/") === 0 || x.indexOf("xl/") === 0 || x.indexOf("ppt/") === 0;
          });

          if (isOffice) {
            checks.push({ status: "info", label: "Документ Office (OOXML)", detail: "Формат docx/xlsx/pptx — это ZIP-контейнер с XML-файлами." });
          }
          if (macros) {
            checks.push({
              status: "warn",
              label: "Документ содержит макросы VBA",
              detail: "Макросы могут выполнять код при открытии. Если документ пришёл от неизвестного отправителя, макросы лучше не включать."
            });
          }
          if (executables.length) {
            checks.push({
              status: "warn",
              label: "В архиве есть исполняемые файлы",
              detail: "Найдено: " + executables.slice(0, 5).join(", ") + (executables.length > 5 ? " и др." : "") + ". Распаковывайте по одному и проверяйте источник."
            });
          } else if (!isOffice) {
            checks.push({
              status: "ok",
              label: "Вложений с исполняемым кодом не найдено",
              detail: entries.length ? "Просмотрено файлов внутри: " + entries.length + "." : "Список вложений прочитать не удалось."
            });
          }
        }

        if (type.kind === "ole") {
          checks.push({
            status: "warn",
            label: "Документ Office старого формата",
            detail: "Форматы .doc/.xls/.ppt могут содержать макросы, и заметить их без специального разбора нельзя."
          });
        }

        if (type.kind === "rtf") {
          checks.push({ status: "info", label: "Документ RTF", detail: "RTF может содержать встроенные объекты. Открывайте только из доверенного источника." });
        }

        if (type.kind === "pdf") {
          var pdfText = new TextDecoder("latin1").decode(bytes.subarray(0, Math.min(bytes.length, 400000)));
          var hasJs = /\/JavaScript|\/JS\b|\/OpenAction|\/Launch/.test(pdfText);
          checks.push({
            status: hasJs ? "warn" : "ok",
            label: hasJs ? "PDF содержит активное содержимое" : "Активного содержимого в PDF не найдено",
            detail: hasJs
              ? "В документе есть /JavaScript, /OpenAction или /Launch — такие PDF могут выполнять действия при открытии."
              : "Не найдено скриптов и авто-действий в проверенной части файла."
          });
        }

        if (file.size === 0) {
          checks.push({ status: "warn", label: "Пустой файл", detail: "Файл нулевого размера — проверять нечего." });
        } else {
          checks.push({ status: "ok", label: "Размер в допустимых пределах", detail: fmtSize(file.size) + " из 128 МБ." });
        }

        return {
          kind: "file",
          title: name,
          subtitle: fmtSize(file.size) + " · " + type.label,
          checks: checks,
          meta: [
            { k: "SHA-256", v: hash, copy: true },
            { k: "Размер", v: fmtSize(file.size) },
            { k: "Тип", v: type.label }
          ]
        };
      });
    });
  }

  /* ---------- ссылки ---------- */

  function analyzeLink(raw) {
    var checks = [];
    var value = (raw || "").trim();
    if (!value) return null;

    var withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : "http://" + value;
    var u;
    try {
      u = new URL(withScheme);
    } catch (e) {
      return {
        kind: "link",
        title: value.slice(0, 90),
        subtitle: "не удалось разобрать адрес",
        verdict: "suspicious",
        checks: [{ status: "warn", label: "Адрес не распознан", detail: "Строка не похожа на ссылку. Проверьте, что скопировали её полностью." }],
        meta: [{ k: "Ввод", v: value.slice(0, 200) }]
      };
    }

    var host = u.hostname.toLowerCase();
    var path = (u.pathname || "") + (u.search || "");
    var labels = host.split(".");
    var tld = labels[labels.length - 1];

    checks.push({
      status: u.protocol === "https:" ? "ok" : "warn",
      label: u.protocol === "https:" ? "Соединение по HTTPS" : "Нет HTTPS",
      detail: u.protocol === "https:"
        ? "Адрес использует защищённое соединение."
        : "Адрес открывается по http — данные передаются без шифрования. Для входа и оплаты это плохой признак."
    });

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf(":") !== -1 || host.charAt(0) === "[") {
      checks.push({
        status: "warn",
        label: "Вместо домена указан IP-адрес",
        detail: "Обычные сайты используют имена. IP-адрес в ссылке часто встречается у фишинга и вредоносных сборок."
      });
    }

    if (host.indexOf("xn--") !== -1) {
      checks.push({
        status: "bad",
        label: "Домен в punycode — возможна подмена",
        detail: "Такой домен содержит нелатинские символы, замаскированные под обычные буквы (например, «а» вместо «a»). Визуально адрес выглядит как известный сайт, но ведёт в другое место."
      });
    }

    if (u.username || u.password) {
      checks.push({
        status: "bad",
        label: "В ссылке есть учётные данные",
        detail: "Конструкция вида «https://bank.ru@злой-сайт.ру» показывает знакомое имя до собаки, а открывает совсем другой адрес."
      });
    }

    var shortener = SHORTENERS.filter(function (s) { return host === s || host.slice(-(s.length + 1)) === "." + s; })[0];
    if (shortener) {
      checks.push({
        status: "warn",
        label: "Сокращённая ссылка",
        detail: "Домен " + shortener + " скрывает настоящий адрес. Проверить, куда он ведёт, можно только перейдя по нему."
      });
    }

    if (BAD_ZONES.indexOf(tld) !== -1) {
      checks.push({
        status: "warn",
        label: "Неблагополучная зона ." + tld,
        detail: "В этой зоне регистрация дешёвая и часто используется для одноразовых фишинговых сайтов. Сама по себе зона не делает сайт опасным, но повышает риск."
      });
    }

    if (labels.length > 4) {
      checks.push({
        status: "warn",
        label: "Слишком много поддоменов",
        detail: "Адрес содержит " + labels.length + " уровня. Так маскируют имя: «bank.ru.secure-login.example.com» выглядит как банк, но домен здесь — example.com."
      });
    }

    var dashes = (host.match(/-/g) || []).length;
    if (dashes >= 2 || (dashes >= 1 && labels[labels.length - 2] && /\d/.test(labels[labels.length - 2]))) {
      checks.push({
        status: "info",
        label: "Дефисы и цифры в домене",
        detail: "Домены вида «sber-online-24.ru» имитируют известные бренды. Настоящие компании обычно используют короткое имя."
      });
    }

    if (value.length > 120) {
      checks.push({
        status: "warn",
        label: "Очень длинный адрес",
        detail: "Длина " + value.length + " символов. Длинные ссылки прячут настоящий адрес и содержат много параметров отслеживания."
      });
    }

    if (/%00|%0a|%0d|[\u0000-\u001f]/.test(value)) {
      checks.push({
        status: "bad",
        label: "Управляющие и кодированные символы",
        detail: "В адресе есть служебные символы. Так ссылку разрывают или подменяют её видимую часть."
      });
    }

    if (/\.(pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(exe|scr|bat|cmd|js|vbs|hta|msi)([?#]|$)/i.test(path)) {
      checks.push({
        status: "bad",
        label: "Файл с двойным расширением в ссылке",
        detail: "Ссылка ведёт на файл вида «документ.pdf.exe» — это программа, а не документ."
      });
    }

    var bait = BAIT_WORDS.filter(function (w) { return path.toLowerCase().indexOf(w) !== -1; });
    if (bait.length) {
      checks.push({
        status: "warn",
        label: "Приманки в пути",
        detail: "В адресе встречаются слова «" + bait.slice(0, 3).join("», «") + "». Так оформляют страницы входа и «подтверждения аккаунта» на чужих доменах."
      });
    }

    if (u.port && u.port !== "80" && u.port !== "443") {
      checks.push({
        status: "info",
        label: "Нестандартный порт " + u.port,
        detail: "Обычные сайты работают на 443 или 80. Другие порты чаще встречаются у служебных и временных серверов."
      });
    }

    if (u.protocol === "javascript:" || /^data:/i.test(withScheme)) {
      checks.push({ status: "bad", label: "Опасная схема", detail: "Схема javascript: или data: может выполнить код при переходе." });
    }

    return {
      kind: "link",
      title: host + (u.pathname && u.pathname !== "/" ? u.pathname : ""),
      subtitle: "полный адрес: " + value.slice(0, 120),
      checks: checks,
      meta: [
        { k: "Домен", v: host },
        { k: "Схема", v: u.protocol.replace(":", "") },
        { k: "Длина", v: String(value.length) + " символов" }
      ]
    };
  }

  /* ---------- текст и код ---------- */

  var TEXT_RULES = [
    { re: /-enc(odedcommand)?\s+[A-Za-z0-9+/=]{40,}/i, s: "bad", l: "PowerShell с закодированной командой", d: "Параметр -EncodedCommand прячет команду в base64. Так оформляют почти все загрузчики вредоносного ПО." },
    { re: /Invoke-Expression|\bIEX\b\s*\(/i, s: "warn", l: "Выполнение строки как кода", d: "Invoke-Expression выполняет произвольный текст как команду — типичный способ обойти проверки." },
    { re: /DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest.*-OutFile/i, s: "warn", l: "Загрузка файла из сети", d: "Скрипт скачивает содержимое из интернета. Проверьте, с какого адреса и что именно загружается." },
    { re: /FromBase64String/i, s: "warn", l: "Раскодирование base64", d: "Скрытая нагрузка часто хранится в base64. После раскодирования она выполняется." },
    { re: /-(w|windowstyle)\s+hidden|-nop\b|-noprofile\b/i, s: "warn", l: "Скрытый запуск", d: "Скрытое окно и отключение профиля используются, чтобы пользователь не увидел происходящее." },
    { re: /DisableRealtimeMonitoring|Add-MpPreference.*Exclusion/i, s: "bad", l: "Отключение защиты", d: "Команда отключает антивирус или добавляет папку в исключения. Легитимные сценарии почти не делают этого скрытно." },
    { re: /(curl|wget)\s[^\n|]{0,200}\|\s*(sh|bash|zsh)/i, s: "bad", l: "Скачать и сразу выполнить", d: "Конструкция «curl … | sh» выполняет код с сайта без проверки. Классический способ доставки." },
    { re: /base64\s+(-d|--decode)[^\n|]{0,80}\|\s*(sh|bash)/i, s: "bad", l: "Раскодировать и выполнить", d: "Содержимое из base64 сразу подаётся в оболочку — обфускация полезной нагрузки." },
    { re: /eval\s*\(\s*atob\s*\(|eval\s*\(\s*unescape\s*\(/i, s: "warn", l: "eval с раскодированием", d: "JavaScript выполняет строку, собранную из base64 или escape-последовательностей." },
    { re: /new\s+Function\s*\(|document\.write\s*\(\s*unescape/i, s: "warn", l: "Динамическое выполнение кода", d: "Код собирается на ходу. Так маскируют вредоносные вставки на страницах." },
    { re: /certutil[^\n]{0,80}-urlcache|bitsadmin\s+\/transfer/i, s: "bad", l: "Загрузка через системные утилиты", d: "certutil и bitsadmin — штатные средства Windows, которые злоумышленники используют для скачивания в обход фильтров." },
    { re: /mshta\s+https?:|regsvr32[^\n]{0,60}\/i:https?:/i, s: "bad", l: "Запуск удалённого кода", d: "mshta и regsvr32 могут выполнить скрипт прямо из интернета, минуя обычную защиту." },
    { re: /rundll32\s+javascript:/i, s: "bad", l: "Выполнение JavaScript через rundll32", d: "Такая конструкция запускает скрипт без браузера и часто используется для обхода защиты." },
    { re: /schtasks[^\n]{0,80}\/create/i, s: "warn", l: "Создание задачи в планировщике", d: "Закрепление в системе: программа будет запускаться сама. Иногда это легитимная установка, иногда — автозапуск вредоносного кода." },
    { re: /reg\s+add[^\n]{0,120}Run/i, s: "warn", l: "Правка автозапуска в реестре", d: "Запись в ключ Run добавляет программу в автозагрузку." }
  ];

  function analyzeText(raw) {
    var value = raw || "";
    if (!value.trim()) return null;
    var sample = value.slice(0, MAX_TEXT);
    var checks = [];
    var hits = 0;

    for (var i = 0; i < TEXT_RULES.length; i++) {
      if (TEXT_RULES[i].re.test(sample)) {
        hits++;
        checks.push({ status: TEXT_RULES[i].s, label: TEXT_RULES[i].l, detail: TEXT_RULES[i].d });
      }
    }

    var b64 = sample.match(/[A-Za-z0-9+/]{120,}={0,2}/g);
    if (b64) {
      checks.push({
        status: "warn",
        label: "Длинная строка base64",
        detail: "Найдено " + b64.length + " фрагмент(ов) длиной более 120 символов. За таким блоком обычно прячется код или ссылка."
      });
      hits++;
    }

    var hexEsc = (sample.match(/\\x[0-9a-fA-F]{2}/g) || []).length;
    if (hexEsc > 20) {
      checks.push({
        status: "warn",
        label: "Много hex-последовательностей",
        detail: "Найдено " + hexEsc + " вхождений вида \\x41 — типичная обфускация, скрывающая читаемый текст."
      });
      hits++;
    }

    var urlEnc = (sample.match(/%[0-9a-fA-F]{2}/g) || []).length;
    if (urlEnc > 30) {
      checks.push({
        status: "info",
        label: "Сильное URL-кодирование",
        detail: "Найдено " + urlEnc + " процентных последовательностей. Может быть как обычной передачей данных, так и маскировкой."
      });
      hits++;
    }

    if (sample.length > MAX_TEXT) {
      checks.push({ status: "info", label: "Проверено начало текста", detail: "Анализ ограничен первыми " + MAX_TEXT.toLocaleString("ru-RU") + " символами." });
    }

    if (!checks.length) {
      checks.push({
        status: "ok",
        label: "Опасных конструкций не найдено",
        detail: "Ни одно из правил не сработало. Это не гарантия: вредоносный код может не использовать проверяемые приёмы."
      });
    }

    var lines = sample.split("\n").length;
    return {
      kind: "text",
      title: "Фрагмент кода или текста",
      subtitle: sample.length.toLocaleString("ru-RU") + " символов · " + lines + " строк",
      checks: checks,
      meta: [
        { k: "Символов", v: String(sample.length) },
        { k: "Строк", v: String(lines) },
        { k: "Сработало правил", v: String(hits) }
      ]
    };
  }

  /* ---------- отрисовка ---------- */

  var VERDICT_TEXT = {
    clean: "Признаков не найдено",
    suspicious: "Есть подозрительные признаки",
    danger: "Обнаружена угроза"
  };

  var ADVICE = {
    file: {
      danger: "Не открывайте файл. Удалите его или отправьте в карантин вашего антивируса. Если он пришёл от знакомого — свяжитесь с ним другим каналом: возможно, его аккаунт взломан.",
      suspicious: "Признаки не доказывают заражение, но файл стоит проверить глубже: полная проверка локальным антивирусом и мнение нескольких движков. Не запускайте, если не ждёте этот файл.",
      clean: "Явных признаков вредоносного кода не найдено. Это не гарантия: новый или специально замаскированный файл может пройти проверку. Запускайте только файлы из источников, которым доверяете."
    },
    link: {
      danger: "Не переходите по ссылке. Судя по адресу, вас пытаются увести на поддельный сайт. Если ссылка пришла от знакомого — проверьте у него другим каналом.",
      suspicious: "Адрес выглядит нетипично. Откройте сайт вручную через поиск по названию компании, а не по ссылке из сообщения. Не вводите логин и пароль, пока не убедитесь в домене.",
      clean: "Приёмов маскировки в адресе не найдено. Это не гарантия: безопасный домен могут взломать, а сайт — подделать. Всегда сверяйте имя домена перед вводом данных."
    },
    text: {
      danger: "Такой код выполняет опасные действия: скачивает и запускает программы, отключает защиту или прячет команды. Не запускайте его.",
      suspicious: "В коде есть конструкции, которые часто используют для доставки вредоносного ПО. Если это чужой скрипт — не запускайте без разбора. Если свой — проверьте, что все части ожидаемы.",
      clean: "Опасных конструкций не найдено. Учтите: смысл задаёт контекст, а вредоносный код может быть собран из безобидных на вид частей."
    }
  };

  function renderResult(r) {
    var card = el("div", "result");

    var top = el("div", "result__top");
    var info = el("div");
    info.appendChild(el("div", "result__name", r.title));
    info.appendChild(el("div", "result__size", r.subtitle || ""));
    top.appendChild(info);
    top.appendChild(el("span", "verdict verdict--" + r.verdict, VERDICT_TEXT[r.verdict]));
    card.appendChild(top);

    var list = el("ul", "checks");
    r.checks.forEach(function (c) {
      var li = el("li", "check check--" + c.status);
      li.appendChild(el("span", "check__dot"));
      var body = el("span");
      body.appendChild(el("span", "check__label", c.label));
      if (c.detail) body.appendChild(el("span", "check__detail", c.detail));
      li.appendChild(body);
      list.appendChild(li);
    });
    card.appendChild(list);

    if (r.meta && r.meta.length) {
      var meta = el("div", "meta");
      r.meta.forEach(function (m) {
        var row = el("div", "meta__row");
        row.appendChild(el("span", "meta__k", m.k));
        var val = el("span", "meta__v", m.v || "недоступно");
        row.appendChild(val);
        if (m.copy && m.v) {
          var copy = el("button", "copy-btn", "копировать");
          copy.type = "button";
          copy.addEventListener("click", function () {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(m.v).then(function () {
                copy.textContent = "скопировано";
                setTimeout(function () { copy.textContent = "копировать"; }, 1600);
              });
            }
          });
          val.appendChild(copy);
        }
        meta.appendChild(row);
      });
      card.appendChild(meta);
    }

    var advice = el("div", "advice");
    advice.textContent = ADVICE[r.kind][r.verdict] + " ";
    var link = el("a", null, "Как читать результат →");
    link.href = "docs/disclaimer.html";
    advice.appendChild(link);
    card.appendChild(advice);

    return card;
  }

  function verdictLabel(v) {
    return VERDICT_TEXT[v];
  }

  function updateSummary() {
    var counts = { clean: 0, suspicious: 0, danger: 0 };
    TOTAL = 0;
    state.results.forEach(function (r) { counts[r.verdict]++; TOTAL++; });

    if (!TOTAL) {
      summaryEl.hidden = true;
      exportBtn.disabled = true;
      clearBtn.disabled = true;
      return;
    }

    summaryEl.innerHTML = "";
    summaryEl.hidden = false;
    exportBtn.disabled = false;
    clearBtn.disabled = false;

    [["Проверено", TOTAL], ["Чисто", counts.clean], ["Подозрительно", counts.suspicious], ["Угроза", counts.danger]]
      .forEach(function (pair) {
        var item = el("span");
        item.appendChild(document.createTextNode(pair[0] + ": "));
        item.appendChild(el("b", null, String(pair[1])));
        summaryEl.appendChild(item);
      });
  }

  function addHistory(r) {
    state.history.unshift({
      name: r.title,
      verdict: r.verdict,
      time: new Date().toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })
    });
    if (state.history.length > 20) state.history.pop();
    renderHistory();
  }

  function renderHistory() {
    if (!state.history.length) {
      historyEl.hidden = true;
      return;
    }
    historyEl.hidden = false;
    historyList.innerHTML = "";
    state.history.forEach(function (h) {
      var row = el("div", "history__row");
      row.appendChild(el("span", "dot dot--" + h.verdict));
      row.appendChild(el("span", "history__name", h.name));
      row.appendChild(el("span", "history__time", h.time));
      historyList.appendChild(row);
    });
  }

  function addResult(r) {
    r.verdict = verdictOf(r.checks);
    state.results.unshift(r);
    results.insertBefore(renderResult(r), results.firstChild);
    addHistory(r);
    updateSummary();
  }

  function setStatus(text) {
    if (!text) { statusEl.hidden = true; return; }
    statusText.textContent = text;
    statusEl.hidden = false;
  }

  /* ---------- файлы: обработчики ---------- */

  function handleFiles(fileList) {
    var files = Array.prototype.slice.call(fileList || []);
    if (!files.length) return;

    setStatus("Читаю " + (files.length > 1 ? files.length + " файла(ов)" : "файл") + "…");

    var chain = Promise.resolve();
    files.slice(0, 10).forEach(function (file) {
      chain = chain.then(function () {
        if (file.size > MAX_BYTES) {
          addResult({
            kind: "file",
            title: file.name,
            subtitle: fmtSize(file.size) + " · слишком большой",
            checks: [{ status: "warn", label: "Превышен лимит", detail: "Лимит — 128 МБ. Файл больше, поэтому проверка не выполнялась." }],
            meta: [{ k: "Размер", v: fmtSize(file.size) }]
          });
          return;
        }
        return analyzeFile(file).then(addResult).catch(function () {
          addResult({
            kind: "file",
            title: file.name,
            subtitle: "не удалось прочитать",
            checks: [{ status: "warn", label: "Ошибка чтения", detail: "Файл занят другой программой или повреждён." }],
            meta: []
          });
        });
      });
    });

    chain.then(function () { setStatus(null); });
  }

  /* ---------- вкладки ---------- */

  var tabs = document.querySelectorAll(".tab");
  var panels = document.querySelectorAll(".panel");

  Array.prototype.forEach.call(tabs, function (tab) {
    tab.addEventListener("click", function () {
      Array.prototype.forEach.call(tabs, function (t) {
        t.classList.toggle("is-active", t === tab);
        t.setAttribute("aria-selected", t === tab ? "true" : "false");
      });
      Array.prototype.forEach.call(panels, function (p) {
        p.hidden = p.getAttribute("data-panel") !== tab.getAttribute("data-tab");
      });
    });
  });

  /* ---------- ссылки и текст ---------- */

  if (linkCheck) {
    linkCheck.addEventListener("click", function () {
      var value = linkInput ? linkInput.value : "";
      if (!value.trim()) { linkInput.focus(); return; }
      setStatus("Разбираю адрес…");
      setTimeout(function () {
        var r = analyzeLink(value);
        if (r) { r.verdict = verdictOf(r.checks); state.results.unshift(r); results.insertBefore(renderResult(r), results.firstChild); addHistory(r); updateSummary(); }
        setStatus(null);
      }, 180);
    });
  }

  if (linkInput) {
    linkInput.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); linkCheck.click(); }
    });
  }

  if (textCheck) {
    textCheck.addEventListener("click", function () {
      var value = textInput ? textInput.value : "";
      if (!value.trim()) { textInput.focus(); return; }
      setStatus("Ищу опасные конструкции…");
      setTimeout(function () {
        var r = analyzeText(value);
        if (r) { r.verdict = verdictOf(r.checks); state.results.unshift(r); results.insertBefore(renderResult(r), results.firstChild); addHistory(r); updateSummary(); }
        setStatus(null);
      }, 180);
    });
  }

  /* ---------- экспорт и очистка ---------- */

  function buildReport() {
    var lines = [];
    lines.push("LK · LikeVIR — отчёт о проверке");
    lines.push("Дата: " + new Date().toLocaleString("ru-RU"));
    lines.push("Результатов: " + state.results.length);
    lines.push("Отчёт носит справочный характер и не гарантирует безопасность.");
    lines.push("");
    state.results.slice().reverse().forEach(function (r, i) {
      lines.push((i + 1) + ". " + r.title);
      lines.push("   Вердикт: " + verdictLabel(r.verdict));
      if (r.subtitle) lines.push("   " + r.subtitle);
      (r.meta || []).forEach(function (m) { lines.push("   " + m.k + ": " + m.v); });
      lines.push("   Проверки:");
      r.checks.forEach(function (c) { lines.push("     - [" + c.status + "] " + c.label + (c.detail ? " — " + c.detail : "")); });
      lines.push("");
    });
    return lines.join("\n");
  }

  if (exportBtn) {
    exportBtn.addEventListener("click", function () {
      if (!state.results.length) return;
      var blob = new Blob([buildReport()], { type: "text/plain;charset=utf-8" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "likevir-report-" + new Date().toISOString().slice(0, 10) + ".txt";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      state.results = [];
      state.history = [];
      results.innerHTML = "";
      renderHistory();
      updateSummary();
    });
  }

  var historyClear = document.getElementById("history-clear");
  if (historyClear) {
    historyClear.addEventListener("click", function () {
      state.history = [];
      renderHistory();
    });
  }

  /* ---------- тема ---------- */

  var themeBtn = document.getElementById("theme-toggle");
  var THEME_KEY = "likevir-theme";

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    if (themeBtn) {
      themeBtn.innerHTML = theme === "light"
        ? '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.2M12 19.3v2.2M4.2 12H2M22 12h-2.2M5.6 5.6l1.6 1.6M16.8 16.8l1.6 1.6M18.4 5.6l-1.6 1.6M7.2 16.8l-1.6 1.6"/></svg>'
        : '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
    }
  }

  var savedTheme = "dark";
  try {
    var stored = localStorage.getItem(THEME_KEY);
    if (stored === "light" || stored === "dark") savedTheme = stored;
  } catch (e) { /* приватный режим */ }
  applyTheme(savedTheme);

  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyTheme(next);
      try { localStorage.setItem(THEME_KEY, next); } catch (e) { /* игнорируем */ }
    });
  }

  /* ---------- состояние ---------- */

  var state = { results: [], history: [] };

  /* ---------- файлы: события ---------- */

  ["dragenter", "dragover"].forEach(function (evt) {
    drop.addEventListener(evt, function (e) {
      e.preventDefault();
      e.stopPropagation();
      drop.classList.add("is-drag");
    });
  });

  ["dragleave", "drop"].forEach(function (evt) {
    drop.addEventListener(evt, function (e) {
      e.preventDefault();
      e.stopPropagation();
      drop.classList.remove("is-drag");
    });
  });

  drop.addEventListener("drop", function (e) {
    if (e.dataTransfer && e.dataTransfer.files) handleFiles(e.dataTransfer.files);
  });

  if (input) {
    input.addEventListener("change", function () {
      handleFiles(input.files);
      input.value = "";
    });
  }

  window.addEventListener("dragover", function (e) { e.preventDefault(); });
  window.addEventListener("drop", function (e) { e.preventDefault(); });
})();
