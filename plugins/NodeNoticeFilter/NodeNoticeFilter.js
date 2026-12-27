// Loon 节点订阅解析器。仅检查名称，不请求网络，不记录订阅内容。
// 未识别的行原样保留。重置提醒和保留关键词优先。
(function () {
  "use strict";

  function decodeBase64(input) {
    var table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var src = input.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(src)) return "";
    src = src.replace(/=+$/, "");
    if (src.length % 4 === 1) return "";
    var bytes = [], value = 0, bits = 0;
    for (var i = 0; i < src.length; i++) {
      value = (value << 6) | table.indexOf(src.charAt(i));
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        var byte = (value >> bits) & 255;
        bytes.push("%" + ("0" + byte.toString(16)).slice(-2));
      }
    }
    try { return decodeURIComponent(bytes.join("")); }
    catch (_) { return ""; }
  }

  function getName(line) {
    var s = line.trim();
    if (!s || /^[#;\[]/.test(s)) return "";
    if (/^(?:ss|ssr|trojan|vmess|vless|anytls|hysteria2|hy2|tuic):\/\//i.test(s)) {
      if (/^vmess:\/\//i.test(s)) {
        try {
          var params = JSON.parse(decodeBase64(s.slice(8).split("#")[0]));
          if (params.ps) return String(params.ps);
        } catch (_) { /* 继续读取 URI 的名称 */ }
      }
      var pos = s.indexOf("#");
      if (pos < 0) return "";
      try { return decodeURIComponent(s.slice(pos + 1)); }
      catch (_) { return ""; }
    }
    var m = s.match(/^(.+?)\s*=\s*(?:trojan|vmess|vless|shadowsocks|shadowsocksr|ss|ssr|anytls|hysteria2|hy2|http|https|socks5|tuic|wireguard)\s*,/i);
    return m ? m[1].trim() : "";
  }

  // 只匹配节点名称。输入框中的符号也按普通文字处理。
  function normalize(text) {
    var invisible = "\u200B\u200C\u200D\uFE0E\uFE0F\uFEFF";
    return Array.from(text).filter(function (ch) {
      return !invisible.includes(ch);
    }).join("").trim().toLowerCase();
  }

  function words(text) {
    if (typeof text !== "string") return [];
    var list = Array.from(text).map(function (ch) {
      return "，、；;\r\n".includes(ch) ? "," : ch;
    }).join("").split(",").map(normalize).filter(Boolean);
    return Array.from(new Set(list));
  }

  function contains(name, list) {
    return list.some(function (word) { return name.includes(word); });
  }

  function isReset(name) {
    if (contains(name, ["重置", "重设", "重設"])) return true;
    var letters = "abcdefghijklmnopqrstuvwxyz0123456789_";
    var i = name.indexOf("reset");
    while (i >= 0) {
      if ((i === 0 || !letters.includes(name[i - 1])) &&
          (i + 5 === name.length || !letters.includes(name[i + 5]))) return true;
      i = name.indexOf("reset", i + 5);
    }
    return false;
  }

  function isNotice(name) {
    // 分隔线、带指示符的栏目标题和已知提示。正常线路中的倍率及 IPv6 不受影响。
    var chars = Array.from(name);
    if (chars.length >= 5 && chars.every(function (ch) {
      return "-_=─━—·".includes(ch);
    })) return true;
    if (name.startsWith("👇") && name.endsWith("👇")) {
      var start = 0;
      while (chars[start] === "👇") start++;
      var title = chars.slice(start).join("").trim();
      if (title.startsWith("二倍计费") || title.startsWith("正常计费区")) return true;
      if (title.startsWith("ipv6")) {
        var tail = title.slice(4).trim();
        if (tail.startsWith("(") || tail.startsWith("（")) return true;
      }
    }
    var i = 0;
    while (i < chars.length && (!chars[i].trim() || "🛩✈🦄📢📣🔔⏳📊".includes(chars[i]))) i++;
    var text = chars.slice(i).join("");
    if (["定期去下方地址重新订阅", "定期去下方地址重新丁阅", "不显示节点换客户端看官网",
         "不显示节点换客户端.看官网", "不显示节点换客户端。看官网"].includes(text)) return true;
    if (text.startsWith("推荐最高返利") && (text.endsWith("%") || text.endsWith("％"))) return true;
    var parts = text.replace("：", ":");
    var pos = parts.indexOf(":");
    if (pos < 0) return false;
    var label = parts.slice(0, pos).trim();
    if (["防失联", "剩余流量", "套餐到期", "tg频道", "tg讨论组"].includes(label)) return true;
    var value = parts.slice(pos + 1).trim();
    return (label === "官网" || label === "备用") &&
      (value.startsWith("https://") || value.startsWith("http://") || value.startsWith("www."));
  }

  function clean(source) {
    var options = typeof $argument === "object" && $argument ? $argument : {};
    var hide = words(options.hide), keep = words(options.keep);
    var plain = source.replace(/^\uFEFF/, "");
    if (/^[A-Za-z0-9+/_=\s-]+$/.test(plain) && plain.length > 60) {
      plain = decodeBase64(plain);
    }
    if (!plain) return source;
    var section = "", routes = 0, remaining = 0;
    var newline = plain.indexOf("\r\n") >= 0 ? "\r\n" : "\n";
    var lines = plain.split(/\r?\n/);
    var base = [], filtered = [];
    lines.forEach(function (line) {
      var header = line.trim().match(/^\[([^\]]+)\]$/);
      if (header) section = header[1].trim().toLowerCase();
      var name = header || (section && section !== "proxy") ? "" : normalize(getName(line));
      var reset = name && isReset(name);
      var protect = !name || reset || contains(name, keep);
      var notice = name && !reset && isNotice(name);
      if (!protect && notice) return;
      base.push(line);
      var route = name && !reset && !notice;
      if (route) routes++;
      if (!protect && contains(name, hide)) return;
      if (route) remaining++;
      filtered.push(line);
    });
    // 过滤词覆盖全部线路时，回退到仅清理常见提示的结果。
    if (!routes) return source;
    var result = remaining ? filtered : base;
    return result.length === lines.length ? source : result.join(newline);
  }

  var input = typeof $resource === "string" ? $resource : "";
  var output = input;
  try {
    if (typeof $resourceType !== "undefined" && Number($resourceType) === 1) {
      output = clean(input);
    }
  } catch (_) { output = input; }
  $done(output);
})();
