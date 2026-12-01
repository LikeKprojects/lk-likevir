(function () {
  "use strict";

  var MAX_BYTES = 128 * 1024 * 1024;
  var EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

  var drop = document.getElementById("drop");
  var input = document.getElementById("file");
  var results = document.getElementById("results");
  var statusEl = document.getElementById("status");
  var statusText = document.getElementById("status-text");

  if (!drop || !input || !results) return;

  var EXEC_EXT = ["exe", "scr", "com", "pif", "dll", "sys", "msi", "cpl", "jar", "apk", "app"];
  var SCRIPT_EXT = ["js", "mjs", "vbs", "vbe", "ps1", "bat", "cmd", "hta", "wsf", "reg", "sh", "py"];
  var DOC_EXT = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv",
                 "jpg", "jpeg", "png", "gif", "webp", "bmp", "svg",
                 "mp3", "mp4", "avi", "mkv", "mov", "wav"];
  var ZIP_EXEC = [".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".hta", ".lnk"];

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

  function analyze(file) {
    var checks = [];
    var name = file.name || "";
    var e = ext(name);
    var pe = prevExt(name);

    return file.arrayBuffer().then(function (buffer) {
      var bytes = new Uint8Array(buffer);
      var type = detectType(bytes);
      var head = new TextDecoder("latin1").decode(bytes.subarray(0, Math.min(bytes.length, 512)));

      return sha256(buffer).then(function (hash) {
        // 1. EICAR
        if (head.indexOf(EICAR) !== -1) {
          checks.push({
            status: "bad",
            label: "Сигнатура тестового вируса EICAR",
            detail: "Содержимое совпадает с эталонным тестовым файлом, который используется для проверки антивирусов. Он безвреден, но ваш антивирус обязан на него реагировать."
          });
        }

        // 2. Real type
        checks.push({
          status: type.kind === "unknown" ? "info" : "ok",
          label: "Определён тип по сигнатуре",
          detail: type.label
        });

        // 3. Extension vs content
        var mismatch = false;
        if (type.kind === "pe" || type.kind === "elf") {
          if (DOC_EXT.indexOf(e) !== -1) mismatch = true;
        }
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

        // 4. Direct executable
        if (EXEC_EXT.indexOf(e) !== -1) {
          checks.push({
            status: "info",
            label: "Исполняемый файл",
            detail: "Файлы такого типа могут менять систему. Проверка не подтверждает их безопасность — источник важнее любого сканера."
          });
        }

        // 5. Script
        if (SCRIPT_EXT.indexOf(e) !== -1) {
          checks.push({
            status: "warn",
            label: "Скрипт",
            detail: "Скрипты выполняют команды при запуске. Многие из них легитимны (установщики, автоматизация), но именно так часто распространяется вредоносный код."
          });
        }

        // 6. Double extension
        if (/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp4|mp3|zip|rar)$/i.test(name) === false &&
            /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp4|mp3|zip|rar)\.(exe|scr|bat|cmd|js|vbs|com|pif|hta|jar|msi)$/i.test(name)) {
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

        // 7. Reverse / control characters in name
        if (/[\u202a-\u202e\u2066-\u2069\u0000-\u001f]/.test(name)) {
          checks.push({
            status: "bad",
            label: "Скрытые символы в имени файла",
            detail: "В имени есть управляющие или реверсивные символы Unicode. Так имя визуально переворачивают, чтобы «exe» выглядел как «txt»."
          });
        }

        // 8. Archives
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
            checks.push({ status: "ok", label: "Вложений с исполняемым кодом не найдено", detail: entries.length ? "Просмотрено файлов внутри: " + entries.length + "." : "Список вложений прочитать не удалось." });
          }
        }

        // 9. Legacy Office
        if (type.kind === "ole") {
          checks.push({
            status: "warn",
            label: "Документ Office старого формата",
            detail: "Форматы .doc/.xls/.ppt могут содержать макросы, и заметить их без специального разбора нельзя."
          });
        }

        // 10. RTF
        if (type.kind === "rtf") {
          checks.push({ status: "info", label: "Документ RTF", detail: "RTF может содержать встроенные объекты. Открывайте только из доверенного источника." });
        }

        // 11. PDF with javascript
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

        // 12. Size limits
        if (file.size === 0) {
          checks.push({ status: "warn", label: "Пустой файл", detail: "Файл нулевого размера — проверять нечего." });
        } else {
          checks.push({ status: "ok", label: "Размер в допустимых пределах", detail: fmtSize(file.size) + " из 128 МБ." });
        }

        var bad = checks.filter(function (c) { return c.status === "bad"; }).length;
        var warn = checks.filter(function (c) { return c.status === "warn"; }).length;
        var verdict = bad > 0 ? "danger" : (warn > 0 ? "suspicious" : "clean");

        return {
          name: name,
          size: file.size,
          type: type.label,
          hash: hash,
          checks: checks,
          verdict: verdict
        };
      });
    });
  }

  var VERDICT_TEXT = {
    clean: "Признаков не найдено",
    suspicious: "Есть подозрительные признаки",
    danger: "Обнаружена угроза"
  };

  function adviceFor(r) {
    if (r.verdict === "danger") {
      return "Не открывайте файл. Удалите его или отправьте в карантин вашего антивируса. Если файл пришёл от знакомого — свяжитесь с ним другим каналом: возможно, его аккаунт взломан.";
    }
    if (r.verdict === "suspicious") {
      return "Признаки не доказывают заражение, но файл стоит проверить глубже: полная проверка локальным антивирусом и мнение нескольких движков. Не запускайте, если не ждёте этот файл.";
    }
    return "Явных признаков вредоносного кода не найдено. Это не гарантия: новый или специально замаскированный файл может пройти проверку. Запускайте только файлы из источников, которым доверяете.";
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function render(r) {
    var card = el("div", "result");

    var top = el("div", "result__top");
    var info = el("div");
    info.appendChild(el("div", "result__name", r.name));
    info.appendChild(el("div", "result__size", fmtSize(r.size) + " · " + r.type));
    var badge = el("span", "verdict verdict--" + r.verdict, VERDICT_TEXT[r.verdict]);
    top.appendChild(info);
    top.appendChild(badge);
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

    var meta = el("div", "meta");
    var row = el("div", "meta__row");
    row.appendChild(el("span", "meta__k", "SHA-256"));
    var val = el("span", "meta__v", r.hash || "недоступно (нужен HTTPS)");
    row.appendChild(val);
    if (r.hash) {
      var copy = el("button", "copy-btn", "копировать");
      copy.type = "button";
      copy.addEventListener("click", function () {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(r.hash).then(function () {
            copy.textContent = "скопировано";
            setTimeout(function () { copy.textContent = "копировать"; }, 1600);
          });
        }
      });
      val.appendChild(copy);
    }
    meta.appendChild(row);
    card.appendChild(meta);

    var advice = el("div", "advice");
    advice.textContent = adviceFor(r) + " ";
    var link = el("a", null, "Как читать результат →");
    link.href = "docs/disclaimer.html";
    advice.appendChild(link);
    card.appendChild(advice);

    return card;
  }

  function setStatus(text) {
    if (!text) { statusEl.hidden = true; return; }
    statusText.textContent = text;
    statusEl.hidden = false;
  }

  function handleFiles(fileList) {
    var files = Array.prototype.slice.call(fileList || []);
    if (!files.length) return;

    var queue = files.slice(0, 10);
    results.innerHTML = "";
    setStatus("Читаю " + (queue.length > 1 ? queue.length + " файла(ов)" : "файл") + "…");

    var chain = Promise.resolve();
    queue.forEach(function (file) {
      chain = chain.then(function () {
        if (file.size > MAX_BYTES) {
          results.appendChild(tooBigCard(file));
          return;
        }
        return analyze(file).then(function (r) {
          results.appendChild(render(r));
        }).catch(function () {
          results.appendChild(errorCard(file));
        });
      });
    });

    chain.then(function () {
      setStatus(null);
    });
  }

  function tooBigCard(file) {
    var card = el("div", "result");
    var top = el("div", "result__top");
    var info = el("div");
    info.appendChild(el("div", "result__name", file.name));
    info.appendChild(el("div", "result__size", fmtSize(file.size) + " · слишком большой"));
    top.appendChild(info);
    top.appendChild(el("span", "verdict verdict--suspicious", "не проверен"));
    card.appendChild(top);
    var p = el("p", "check__detail", "Лимит — 128 МБ. Файл больше, поэтому проверка не выполнялась.");
    card.appendChild(p);
    return card;
  }

  function errorCard(file) {
    var card = el("div", "result");
    var top = el("div", "result__top");
    var info = el("div");
    info.appendChild(el("div", "result__name", file.name));
    top.appendChild(info);
    top.appendChild(el("span", "verdict verdict--suspicious", "ошибка"));
    card.appendChild(top);
    card.appendChild(el("p", "check__detail", "Не удалось прочитать файл. Возможно, он занят другой программой."));
    return card;
  }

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

  input.addEventListener("change", function () {
    handleFiles(input.files);
    input.value = "";
  });

  window.addEventListener("dragover", function (e) { e.preventDefault(); });
  window.addEventListener("drop", function (e) { e.preventDefault(); });
})();
