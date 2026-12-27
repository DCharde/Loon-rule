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

  // 只匹配节点名称。关键词列表中的符号按普通文字处理。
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

  // 每一条规则只编译一次。所有词都按字面查找，不执行输入内容。
  // 非优先于与，与优先于或。分号或换行相当于另加一条规则。
  function compileRule(input) {
    var s = normalize(input), pos = 0;
    var quotes = { '"': '"', "'": "'", "“": "”", "‘": "’", "「": "」", "『": "』" };
    function space() { while (pos < s.length && !s[pos].trim()) pos++; }
    function take(token) {
      space();
      if (!s.startsWith(token, pos)) return false;
      pos += token.length;
      return true;
    }
    function invalid() { throw new Error("规则不完整"); }
    function atom(depth) {
      if (depth > 48) invalid();
      if (take("不包含") || take("不含") || take("非")) {
        var not = atom(depth + 1);
        return function (name) { return !not(name); };
      }
      if (take("(") || take("（")) {
        var inner = either(depth + 1);
        if (!take(")") && !take("）")) invalid();
        return inner;
      }
      if (!take("包含")) take("含");
      space();
      var start = pos, end, term, closer = quotes[s[pos]];
      if (closer) {
        start = ++pos;
        end = s.indexOf(closer, start);
        if (end < 0) invalid();
        term = s.slice(start, end).trim();
        pos = end + 1;
      } else {
        while (pos < s.length && !"与且或非()（）「」『』“”‘’\"'".includes(s[pos]) &&
               !s.startsWith("并且", pos) && !s.startsWith("不含", pos) &&
               !s.startsWith("不包含", pos)) pos++;
        term = s.slice(start, pos).trim();
      }
      if (!term) invalid();
      return function (name) { return name.includes(term); };
    }
    function both(depth) {
      var tests = [atom(depth)];
      while (take("并且") || take("且") || take("与")) tests.push(atom(depth));
      if (tests.length === 1) return tests[0];
      return function (name) { return tests.every(function (test) { return test(name); }); };
    }
    function either(depth) {
      var tests = [both(depth)];
      while (take("或者") || take("或")) tests.push(both(depth));
      if (tests.length === 1) return tests[0];
      return function (name) { return tests.some(function (test) { return test(name); }); };
    }
    var result = either(0);
    space();
    if (pos !== s.length) invalid();
    return result;
  }

  function rulesFrom(text) {
    var rules = [];
    if (typeof text === "string") {
      text.split("；").join("\n").split(";").join("\n").split("\r").join("\n")
        .split("\n").forEach(function (line) {
          if (!line.trim()) return;
          try { rules.push(compileRule(line)); }
          catch (_) { /* 忽略不完整的一条，其余规则照常生效。 */ }
        });
    }
    return rules;
  }

  // 词表的默认值全部在插件 [Argument] 中，便于在 Loon 里修改。
  function settings(options) {
    function raw(key) { return typeof options[key] === "string" ? options[key] : ""; }
    var data = { rules: rulesFrom(raw("rules")), icons: normalize(raw("icons")), bars: raw("bars").split("＝").join("＝=") };
    ["hide", "keep", "links", "schemes", "resets", "labels", "messages", "promo", "titles"].forEach(function (key) {
      data[key] = words(raw(key));
    });
    return data;
  }

  function resetMatch(name, list) {
    return list.some(function (word) {
      if (word !== "reset") return name.includes(word);
      var letters = "abcdefghijklmnopqrstuvwxyz0123456789_";
      for (var i = name.indexOf(word); i !== -1; i = name.indexOf(word, i + word.length)) {
        if ((i === 0 || !letters.includes(name[i - 1])) &&
            (i + word.length === name.length || !letters.includes(name[i + word.length]))) return true;
      }
      return false;
    });
  }

  function starts(text, list) {
    return list.some(function (term) { return text.startsWith(term); });
  }

  function isNotice(name, cfg) {
    var chars = Array.from(name);
    if (chars.length >= 5 && chars.every(function (ch) { return cfg.bars.includes(ch); })) return true;
    if (name.startsWith("👇") && name.endsWith("👇")) {
      var start = 0;
      while (chars[start] === "👇") start++;
      var title = chars.slice(start).join("").trim();
      var compact = title.split(" ").join("").split("　").join("");
      if (starts(title, cfg.titles) || starts(compact, cfg.titles)) return true;
    }
    var i = 0;
    while (i < chars.length && (!chars[i].trim() || cfg.icons.includes(chars[i]))) i++;
    var text = chars.slice(i).join("");
    if (cfg.messages.includes(text)) return true;
    if (starts(text, cfg.promo) && (text.endsWith("%") || text.endsWith("％"))) return true;
    var parts = text.replace("：", ":");
    var pos = parts.indexOf(":");
    if (pos < 0) return false;
    var label = parts.slice(0, pos).trim();
    return cfg.labels.includes(label) ||
      (cfg.links.includes(label) && starts(parts.slice(pos + 1).trim(), cfg.schemes));
  }

  function clean(source) {
    var options = typeof $argument === "object" && $argument ? $argument : {};
    var cfg = settings(options);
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
      var reset = name && resetMatch(name, cfg.resets);
      var protect = !name || reset || contains(name, cfg.keep);
      var notice = name && !reset && isNotice(name, cfg);
      if (!protect && notice) return;
      base.push(line);
      var route = name && !reset && !notice;
      if (route) routes++;
      if (!protect && (contains(name, cfg.hide) || cfg.rules.some(function (test) { return test(name); }))) return;
      if (route) remaining++;
      filtered.push(line);
    });
    // 自定义条件覆盖全部线路时，回退到仅清理常见提示的结果。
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
