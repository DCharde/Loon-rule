// Loon 节点订阅解析器。仅检查名称，不请求网络，不记录订阅内容。
// 未识别的行原样保留。没有可识别的真实节点时返回原文。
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

  function isReset(name) {
    return /重置|重设|重設|\breset\b/i.test(name);
  }

  function isNotice(name) {
    var n = name.replace(/[\u200B-\u200D\uFE0E\uFE0F\uFEFF]/g, "").trim();
    if (!n || isReset(n)) return false;
    if (/^[-_=─━—·]{5,}$/.test(n)) return true;
    if (/^👇+\s*(?:二倍计费|正常计费区|IPv6\s*[(（]).*👇+$/iu.test(n)) return true;

    n = n.replace(/^(?:🛩|✈|🦄|📢|📣|🔔|⏳|📊|\s)+/u, "");
    return /^(?:定期去下方地址重新[订丁]阅|不显示节点换客户端[.。]?看官网)$/.test(n) ||
      /^(?:官网|备用)\s*[:：]\s*(?:https?:\/\/|www\.)/i.test(n) ||
      /^(?:防失联|剩余流量|套餐到期|TG频道|TG讨论组)\s*[:：]/i.test(n) ||
      /^推荐最高返利.*[%％]$/.test(n);
  }

  function clean(source) {
    var plain = source.replace(/^\uFEFF/, "");
    if (/^[A-Za-z0-9+/_=\s-]+$/.test(plain) && plain.length > 60) {
      plain = decodeBase64(plain);
    }
    if (!plain) return source;
    var section = "", removed = 0, routes = 0;
    var newline = plain.indexOf("\r\n") >= 0 ? "\r\n" : "\n";
    var result = plain.split(/\r?\n/).filter(function (line) {
      var header = line.trim().match(/^\[([^\]]+)\]$/);
      if (header) {
        section = header[1].trim().toLowerCase();
        return true;
      }
      if (section && section !== "proxy") return true;
      var name = getName(line);
      if (!name) return true;
      if (isNotice(name)) {
        removed++;
        return false;
      }
      if (!isReset(name)) routes++;
      return true;
    });
    return removed && routes ? result.join(newline) : source;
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
