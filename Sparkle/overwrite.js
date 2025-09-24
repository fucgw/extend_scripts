const CHAIN_RUNTIME = {
  testUrl: "https://www.gstatic.com/generate_204",
  testInterval: 300,
  tolerance: 20,
  ssFallbackCipher: "chacha20-ietf-poly1305"
};

const CHAIN_PROXY_CONFIG = {
  enabled: true,
  externalSSNodes: [
    {
      name: "US Residential",
      type: "ss",
      server: "123.123.123.123",
      port: 22222,
      cipher: "aes-128-gcm",
      password: "fucgw",
      udp: true
    },
    "socks5://114514:1919810@1.1.1.1:23333",
    "hysteria2://Linux.do@woshishabi.com:4443?sni=hltv.com&insecure=0#hy2-in-proxy"
  ],
  jumpNodePatterns: [".*香港.*", ".*HK.*", ".*新加坡.*", ".*SG.*"],
  createChainForEachJump: false,
  chainGroupName: "Chain Proxies",
  autoGroupName: "Chain Auto",
  jumpGroupName: "Chain Jump",
  addToHighQuality: true,
  jumpMode: "auto"
};

const SUPPORTED_NODE_TYPES = new Set([
  "ss",
  "ssr",
  "vmess",
  "vless",
  "trojan",
  "hysteria2",
  "tuic",
  "http",
  "socks5"
]);

const KNOWN_SS_CIPHERS = new Set([
  "aes-128-gcm",
  "aes-192-gcm",
  "aes-256-gcm",
  "chacha20-ietf-poly1305",
  "xchacha20-ietf-poly1305",
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305"
]);

function padBase64(b64) {
  const m = b64.length % 4;
  return m === 0 ? b64 : b64 + "====".slice(m);
}

function b64Decode(str) {
  try {
    if (typeof atob === "function") {
      return atob(str);
    }
  } catch (err) {
    console.warn("[URI Parser] atob decode failed", err.message);
  }
  if (typeof Buffer !== "undefined") {
    return Buffer.from(str, "base64").toString("utf8");
  }
  throw new Error("Base64 decode not supported");
}

function decodeSSBase64(maybeB64) {
  const b64 = padBase64(maybeB64.replace(/-/g, "+").replace(/_/g, "/"));
  return b64Decode(b64);
}

function parseQuery(qs = "") {
  const out = {};
  if (!qs) {
    return out;
  }
  const pairs = qs.split("&");
  for (const kv of pairs) {
    if (!kv) {
      continue;
    }
    const i = kv.indexOf("=");
    const k = i >= 0 ? kv.slice(0, i) : kv;
    const v = i >= 0 ? kv.slice(i + 1) : "";
    try {
      out[decodeURIComponent(k)] = decodeURIComponent(v.replace(/\+/g, "%20"));
    } catch (err) {
      out[k] = v;
    }
  }
  return out;
}

function readTagFromHash(hash) {
  if (!hash) {
    return "";
  }
  const h = hash.startsWith("#") ? hash.slice(1) : hash;
  try {
    return decodeURIComponent(h);
  } catch (err) {
    return h;
  }
}

function stripIPv6Brackets(value) {
  if (value && value.startsWith("[") && value.endsWith("]")) {
    return value.slice(1, -1);
  }
  return value;
}

function splitUriCore(uri) {
  const s = uri.trim().replace(/^[a-z0-9+.-]+:\/\//i, "");
  let rest = s;
  let hash = "";
  let query = "";
  const hi = rest.indexOf("#");
  if (hi >= 0) {
    hash = rest.slice(hi + 1);
    rest = rest.slice(0, hi);
  }
  const qi = rest.indexOf("?");
  if (qi >= 0) {
    query = rest.slice(qi + 1);
    rest = rest.slice(0, qi);
  }
  let userinfo = "";
  let hostport = rest;
  const at = rest.lastIndexOf("@");
  if (at >= 0) {
    userinfo = rest.slice(0, at);
    hostport = rest.slice(at + 1);
  }
  let host = hostport;
  let portStr = "";
  if (hostport.startsWith("[")) {
    const rb = hostport.indexOf("]");
    if (rb >= 0) {
      host = hostport.slice(0, rb + 1);
      const after = hostport.slice(rb + 1);
      if (after.startsWith(":")) {
        portStr = after.slice(1);
      }
    }
  } else {
    const lc = hostport.lastIndexOf(":");
    if (lc > 0) {
      host = hostport.slice(0, lc);
      portStr = hostport.slice(lc + 1);
    }
  }
  return {
    userinfo,
    host: stripIPv6Brackets(host),
    port: Number(portStr || "0"),
    query,
    hash
  };
}

function parseSS(uri, { namePrefix, defaultCipher, udp }) {
  let rest = uri.trim().slice(5);
  let tag = "";
  const hi = rest.indexOf("#");
  if (hi >= 0) {
    tag = readTagFromHash(rest.slice(hi));
    rest = rest.slice(0, hi);
  }
  const qi = rest.indexOf("?");
  if (qi >= 0) {
    rest = rest.slice(0, qi);
  }
  const parseClear = (value) => {
    const at = value.indexOf("@");
    if (at < 0) {
      throw new Error("SS URI missing @: " + uri);
    }
    const userinfo = value.slice(0, at);
    const hostport = value.slice(at + 1);
    const lcu = userinfo.lastIndexOf(":");
    if (lcu < 0) {
      throw new Error("SS URI missing user:pass: " + uri);
    }
    let m1 = userinfo.slice(0, lcu);
    let m2 = userinfo.slice(lcu + 1);
    const lch = hostport.lastIndexOf(":");
    if (lch <= 0) {
      throw new Error("SS URI missing host:port: " + uri);
    }
    const server = hostport.slice(0, lch).trim();
    const portStr = hostport.slice(lch + 1).trim();
    const port = Number(portStr);
    if (!Number.isFinite(port)) {
      throw new Error("Invalid port: " + portStr);
    }
    let cipher = m1;
    let password = m2;
    if (!KNOWN_SS_CIPHERS.has(cipher) && KNOWN_SS_CIPHERS.has(m2)) {
      cipher = m2;
      password = m1;
    }
    if (!KNOWN_SS_CIPHERS.has(cipher)) {
      password = m2;
      cipher = defaultCipher;
    }
    const name = tag || `${namePrefix} ${server}:${port}`;
    return { name, type: "ss", server, port, cipher, password, udp };
  };
  if (rest.includes("@")) {
    return parseClear(rest);
  }
  return parseClear(decodeSSBase64(rest));
}

function parseSSR(uri, { namePrefix, udp }) {
  const rest = uri.trim().slice(6);
  const decoded = decodeSSBase64(rest);
  const [main, queryStr = ""] = decoded.split("/?");
  const parts = (main || "").split(":");
  if (parts.length < 6) {
    throw new Error("Invalid SSR entry: " + decoded);
  }
  const [server, portStr, protocol, method, obfs, passB64] = parts;
  const port = Number(portStr);
  const password = decodeSSBase64(passB64 || "");
  const q = parseQuery(queryStr);
  const name = q.remarks ? decodeSSBase64(q.remarks) : `${namePrefix} ${server}:${port}`;
  const obj = { type: "ssr", name, server, port, protocol, cipher: method, obfs, password, udp };
  if (q.obfsparam) {
    obj.obfsparam = decodeSSBase64(q.obfsparam);
  }
  if (q.protoparam) {
    obj.protoparam = decodeSSBase64(q.protoparam);
  }
  return obj;
}

function parseVMess(uri, { namePrefix, udp }) {
  const rest = uri.trim().slice(8);
  const decoded = b64Decode(rest.replace(/-/g, "+").replace(/_/g, "/"));
  const obj = JSON.parse(decoded);
  const name = obj.ps || `${namePrefix} ${obj.add}:${obj.port}`;
  const out = {
    type: "vmess",
    name,
    server: obj.add,
    port: Number(obj.port),
    uuid: obj.id,
    alterId: Number(obj.aid || obj.alterId || 0),
    cipher: obj.cipher || "auto",
    udp
  };
  if (obj.sni || obj.host) {
    out.sni = obj.sni || obj.host;
  }
  if (obj.tls === "tls" || obj.tls === true) {
    out.tls = true;
  }
  if (obj.scv) {
    out["skip-cert-verify"] = obj.scv;
  } else if (Object.prototype.hasOwnProperty.call(obj, "skip-cert-verify")) {
    out["skip-cert-verify"] = obj["skip-cert-verify"];
  }
  const net = (obj.net || "tcp").toLowerCase();
  out.network = net;
  if (net === "ws") {
    out["ws-opts"] = {
      path: obj.path || "/",
      headers: obj.host ? { Host: obj.host } : undefined
    };
  }
  if (net === "grpc") {
    out["grpc-opts"] = { "grpc-service-name": obj.serviceName || obj.service || "" };
  }
  if (obj.security) {
    out.security = obj.security;
  }
  return out;
}

function parseVLESS(uri, { namePrefix, udp }) {
  const { userinfo, host, port, query, hash } = splitUriCore(uri);
  const q = parseQuery(query);
  const uuid = decodeURIComponent(userinfo || "");
  const name = readTagFromHash(hash) || `${namePrefix} ${host}:${port}`;
  const obj = { type: "vless", name, server: host, port, uuid, udp };
  if (q.encryption) {
    obj.encryption = q.encryption;
  }
  if (q.security && q.security.toLowerCase() !== "none") {
    const security = q.security.toLowerCase();
    if (security === "tls" || security === "reality") {
      obj.tls = true;
    }
    obj.security = q.security;
  }
  if (q.sni) {
    obj.servername = q.sni;
  }
  if (q.fp) {
    obj["client-fingerprint"] = q.fp;
  }
  if (q.flow) {
    obj.flow = q.flow;
  }
  const type = (q.type || q.network || "tcp").toLowerCase();
  obj.network = type;
  if (type === "ws") {
    obj["ws-opts"] = {
      path: q.path || "/",
      headers: {}
    };
    const hostHeader = q.host || q.sni;
    if (hostHeader) {
      obj["ws-opts"].headers.Host = hostHeader;
    }
  }
  if (type === "grpc") {
    obj["grpc-opts"] = { "grpc-service-name": q.serviceName || q.service || "" };
  }
  if (type === "http" || type === "h2") {
    obj["http-opts"] = { path: q.path ? [q.path] : undefined, headers: {} };
    const hostHeader = q.host || q.sni;
    if (hostHeader) {
      obj["http-opts"].headers.Host = [hostHeader];
    }
  }
  return obj;
}

function parseTrojan(uri, { namePrefix, udp }) {
  const { userinfo, host, port, query, hash } = splitUriCore(uri);
  const q = parseQuery(query);
  const password = decodeURIComponent(userinfo || "");
  const name = readTagFromHash(hash) || `${namePrefix} ${host}:${port}`;
  const obj = { type: "trojan", name, server: host, port, password, udp };
  if (q.sni || q.peer) {
    obj.sni = q.sni || q.peer;
  }
  if (q.alpn) {
    obj.alpn = q.alpn.split(",").map((s) => s.trim()).filter(Boolean);
  }
  if (q.insecure === "1") {
    obj["skip-cert-verify"] = true;
  }
  const type = (q.type || q.network || "tcp").toLowerCase();
  obj.network = type;
  if (type === "ws") {
    obj["ws-opts"] = { path: q.path || "/", headers: {} };
    const hostHeader = q.host || obj.sni;
    if (hostHeader) {
      obj["ws-opts"].headers.Host = hostHeader;
    }
  }
  if (type === "grpc") {
    obj["grpc-opts"] = { "grpc-service-name": q.serviceName || q.service || "" };
  }
  return obj;
}

function parseHysteria2(uri, { namePrefix, udp }) {
  const { userinfo, host, port, query, hash } = splitUriCore(uri);
  const q = parseQuery(query);
  const name = readTagFromHash(hash) || `${namePrefix} ${host}:${port}`;
  const pwdFromUser = decodeURIComponent(userinfo || "");
  const password = pwdFromUser || q.auth || q.password || "";
  const obj = { type: "hysteria2", name, server: host, port, udp, password };
  if (q.sni) {
    obj.sni = q.sni;
  }
  if (q.alpn) {
    obj.alpn = q.alpn.split(",").map((s) => s.trim()).filter(Boolean);
  }
  if (q.insecure === "1" || q.insecure === "true") {
    obj["skip-cert-verify"] = true;
  }
  if (q.obfs) {
    obj.obfs = q.obfs;
    if (q["obfs-password"]) {
      obj["obfs-password"] = q["obfs-password"];
    }
  }
  return obj;
}

function parseTUIC(uri, { namePrefix, udp }) {
  const { userinfo, host, port, query, hash } = splitUriCore(uri);
  const q = parseQuery(query);
  let user = decodeURIComponent(userinfo || "");
  let uuid = "";
  let password = q.password || "";
  if (user.includes(":")) {
    const i = user.indexOf(":");
    uuid = user.slice(0, i);
    if (!password) {
      password = user.slice(i + 1);
    }
  } else {
    uuid = user || q.uuid || "";
    if (!password) {
      password = q.password || "";
    }
  }
  const name = readTagFromHash(hash) || `${namePrefix} ${host}:${port}`;
  const obj = { type: "tuic", name, server: host, port, uuid, password, udp };
  if (q.sni) {
    obj.sni = q.sni;
  }
  if (q.alpn) {
    obj.alpn = q.alpn.split(",").map((s) => s.trim()).filter(Boolean);
  }
  if (q.insecure === "1") {
    obj["skip-cert-verify"] = true;
  }
  if (q.congestion_control) {
    obj["congestion-controller"] = q.congestion_control;
  }
  if (q["udp-relay-mode"]) {
    obj["udp-relay-mode"] = q["udp-relay-mode"];
  }
  return obj;
}

function parseHTTP(uri, { namePrefix }) {
  const { userinfo, host, port, hash } = splitUriCore(uri);
  let username = "";
  let password = "";
  if (userinfo) {
    const i = userinfo.indexOf(":");
    if (i >= 0) {
      username = decodeURIComponent(userinfo.slice(0, i));
      password = decodeURIComponent(userinfo.slice(i + 1));
    } else {
      username = decodeURIComponent(userinfo);
    }
  }
  const name = readTagFromHash(hash) || `${namePrefix} ${host}:${port}`;
  return { type: "http", name, server: host, port, username, password, tls: uri.startsWith("https://") };
}

function parseSOCKS(uri, { namePrefix, udp }) {
  const fixed = uri.replace(/^socks:\/\//i, "socks5://");
  const { userinfo, host, port, hash } = splitUriCore(fixed);
  let username = "";
  let password = "";
  if (userinfo) {
    const i = userinfo.indexOf(":");
    if (i >= 0) {
      username = decodeURIComponent(userinfo.slice(0, i));
      password = decodeURIComponent(userinfo.slice(i + 1));
    } else {
      username = decodeURIComponent(userinfo);
    }
  }
  const name = readTagFromHash(hash) || `${namePrefix} ${host}:${port}`;
  return { type: "socks5", name, server: host, port, username, password, udp };
}

function parseProxyUriToNode(uri, options = {}) {
  if (typeof uri !== "string") {
    throw new Error("Invalid proxy URI: " + uri);
  }
  const { namePrefix = "Chain", defaultCipher = CHAIN_RUNTIME.ssFallbackCipher, udp = true } = options;
  const lower = uri.trim().toLowerCase();
  if (lower.startsWith("ss://")) {
    return parseSS(uri, { namePrefix, defaultCipher, udp });
  }
  if (lower.startsWith("ssr://")) {
    return parseSSR(uri, { namePrefix, udp });
  }
  if (lower.startsWith("vmess://")) {
    return parseVMess(uri, { namePrefix, udp });
  }
  if (lower.startsWith("vless://")) {
    return parseVLESS(uri, { namePrefix, udp });
  }
  if (lower.startsWith("trojan://")) {
    return parseTrojan(uri, { namePrefix, udp });
  }
  if (lower.startsWith("hysteria2://")) {
    return parseHysteria2(uri, { namePrefix, udp });
  }
  if (lower.startsWith("tuic://")) {
    return parseTUIC(uri, { namePrefix, udp });
  }
  if (lower.startsWith("http://") || lower.startsWith("https://")) {
    return parseHTTP(uri, { namePrefix });
  }
  if (lower.startsWith("socks://") || lower.startsWith("socks5://") || lower.startsWith("socks5h://")) {
    return parseSOCKS(uri, { namePrefix, udp });
  }
  throw new Error("Unsupported proxy scheme: " + uri);
}

function normalizeExternalSSNodes(list) {
  if (!Array.isArray(list)) {
    return [];
  }
  const out = [];
  for (const item of list) {
    if (!item) {
      continue;
    }
    if (typeof item === "string") {
      try {
        out.push(parseProxyUriToNode(item));
      } catch (err) {
        console.warn("[URI Parser] skip invalid entry", item, err.message);
      }
    } else if (typeof item === "object") {
      if (item.type && SUPPORTED_NODE_TYPES.has(item.type) && item.server && item.port) {
        out.push({ udp: true, ...item });
      } else {
        console.warn("[URI Parser] skip incomplete proxy object", item);
      }
    }
  }
  return out;
}

function dedupe(values) {
  return Array.from(new Set((values || []).filter(Boolean)));
}

function findJumpNodes(proxies) {
  if (!CHAIN_PROXY_CONFIG.enabled || !CHAIN_PROXY_CONFIG.jumpNodePatterns) {
    return [];
  }
  const patterns = CHAIN_PROXY_CONFIG.jumpNodePatterns.map((pattern) => new RegExp(pattern, "i"));
  const jumpNodes = [];
  for (const proxy of proxies || []) {
    const name = proxy.name || "";
    if (
      name.includes("剩余流量") ||
      name.includes("距离下次重置") ||
      name.includes("套餐到期") ||
      name.includes("官网") ||
      name.includes("看不到节点")
    ) {
      continue;
    }
    if (patterns.some((re) => re.test(name))) {
      jumpNodes.push(proxy);
    }
  }
  return jumpNodes;
}

function createChainProxies(jumpNodes, externalNodes) {
  if (!CHAIN_PROXY_CONFIG.enabled || !externalNodes || externalNodes.length === 0) {
    return [];
  }
  const hasJumpers = Array.isArray(jumpNodes) && jumpNodes.length > 0;
  if (!hasJumpers) {
    return [];
  }
  const chainProxies = [];
  if (CHAIN_PROXY_CONFIG.createChainForEachJump) {
    for (const jump of jumpNodes) {
      for (const ext of externalNodes) {
        const name = `[链] ${jump.name} → ${ext.name || ext.server}`;
        chainProxies.push({ ...ext, name, "dialer-proxy": jump.name });
      }
    }
  } else {
    for (const ext of externalNodes) {
      const name = `[链] ${ext.name || ext.server}`;
      chainProxies.push({ ...ext, name, "dialer-proxy": CHAIN_PROXY_CONFIG.jumpGroupName });
    }
  }
  return chainProxies;
}

function ensureProxyList(config) {
  if (!Array.isArray(config.proxies)) {
    config.proxies = [];
  }
  return config.proxies;
}

function mergeProxies(target, additions) {
  const nameSet = new Set((target || []).map((item) => item.name));
  for (const proxy of additions) {
    if (!nameSet.has(proxy.name)) {
      target.push(proxy);
      nameSet.add(proxy.name);
    }
  }
  return target;
}

function upsertGroup(groups, group) {
  const idx = groups.findIndex((item) => item.name === group.name);
  if (idx >= 0) {
    groups[idx] = group;
  } else {
    groups.push(group);
  }
}

function appendProxyOption(groups, groupName, option) {
  const target = groups.find((item) => item.name === groupName);
  if (!target || !Array.isArray(target.proxies)) {
    return;
  }
  if (!target.proxies.includes(option)) {
    target.proxies.push(option);
  }
}

function buildJumpGroup(jumpNodes) {
  if (!jumpNodes.length) {
    return null;
  }
  const jumpNames = dedupe(jumpNodes.map((node) => node.name));
  const group = {
    name: CHAIN_PROXY_CONFIG.jumpGroupName,
    type: CHAIN_PROXY_CONFIG.jumpMode === "auto" ? "url-test" : "select",
    proxies: jumpNames,
    icon: "https://fastly.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Bypass.png"
  };
  if (group.type === "url-test") {
    group.tolerance = CHAIN_RUNTIME.tolerance;
    group.url = CHAIN_RUNTIME.testUrl;
    group.interval = CHAIN_RUNTIME.testInterval;
  }
  return group;
}

function buildChainSelectGroup(chainProxies) {
  const names = dedupe(chainProxies.map((node) => node.name));
  return {
    name: CHAIN_PROXY_CONFIG.chainGroupName,
    type: "select",
    proxies: [CHAIN_PROXY_CONFIG.autoGroupName, "DIRECT", ...names],
    icon: "https://fastly.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Rocket.png"
  };
}

function buildChainAutoGroup(chainProxies) {
  const names = dedupe(chainProxies.map((node) => node.name));
  return {
    name: CHAIN_PROXY_CONFIG.autoGroupName,
    type: "url-test",
    proxies: names,
    tolerance: CHAIN_RUNTIME.tolerance,
    url: CHAIN_RUNTIME.testUrl,
    interval: CHAIN_RUNTIME.testInterval,
    icon: "https://fastly.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Auto.png"
  };
}

function applyBaseProfile(config) {
  config["proxy-groups"] = [
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/Static.png",
      "include-all": true,
      "exclude-filter": "(?i)GB|Traffic|Expire|Premium|频道|订阅|ISP|流量|到期|重置",
      name: "PROXY",
      type: "select",
      proxies: ["AUTO", "HK AUTO", "SG AUTO", "JP AUTO", "US AUTO"]
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/Urltest.png",
      "include-all": true,
      "exclude-filter": "(?i)GB|Traffic|Expire|Premium|频道|订阅|ISP|流量|到期|重置",
      name: "AUTO",
      type: "url-test",
      interval: 300
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/OpenAI.png",
      name: "AIGC",
      type: "select",
      proxies: ["SG AUTO", "JP AUTO", "US AUTO"]
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/Telegram.png",
      name: "Telegram",
      type: "select",
      proxies: ["HK AUTO", "SG AUTO", "JP AUTO", "US AUTO"]
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/Google.png",
      name: "Google",
      type: "select",
      proxies: ["HK AUTO", "SG AUTO", "JP AUTO", "US AUTO"]
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/HK.png",
      "include-all": true,
      "exclude-filter": "(?i)GB|Traffic|Expire|Premium|频道|订阅|ISP|流量|到期|重置",
      filter: "(?i)香港|Hong Kong|HK|��",
      name: "HK AUTO",
      type: "url-test",
      interval: 300
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/SG.png",
      "include-all": true,
      "exclude-filter": "(?i)GB|Traffic|Expire|Premium|频道|订阅|ISP|流量|到期|重置",
      filter: "(?i)新加坡|Singapore|��",
      name: "SG AUTO",
      type: "url-test",
      interval: 300
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/JP.png",
      "include-all": true,
      "exclude-filter": "(?i)GB|Traffic|Expire|Premium|频道|订阅|ISP|流量|到期|重置",
      filter: "(?i)日本|Japan|��",
      name: "JP AUTO",
      type: "url-test",
      interval: 300
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/US.png",
      "include-all": true,
      "exclude-filter": "(?i)GB|Traffic|Expire|Premium|频道|订阅|ISP|流量|到期|重置",
      filter: "(?i)美国|USA|��",
      name: "US AUTO",
      type: "url-test",
      interval: 300
    },
    {
      icon: "https://testingcf.jsdelivr.net/gh/Orz-3/mini@master/Color/Global.png",
      "include-all": true,
      "exclude-filter": "(?i)GB|Traffic|Expire|Premium|频道|订阅|ISP|流量|到期|重置",
      proxies: ["AUTO", "HK AUTO", "SG AUTO", "JP AUTO", "US AUTO"],
      name: "GLOBAL",
      type: "select"
    }
  ];
  if (!config["rule-providers"]) {
    config["rule-providers"] = {};
  }
  config["rule-providers"] = Object.assign(config["rule-providers"], {
    private: {
      url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.yaml",
      path: "./ruleset/private.yaml",
      behavior: "domain",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    cn_domain: {
      url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.yaml",
      path: "./ruleset/cn_domain.yaml",
      behavior: "domain",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    telegram_domain: {
      url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.yaml",
      path: "./ruleset/telegram_domain.yaml",
      behavior: "domain",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    google_domain: {
      url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.yaml",
      path: "./ruleset/google_domain.yaml",
      behavior: "domain",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    "geolocation-!cn": {
      url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/geolocation-!cn.yaml",
      path: "./ruleset/geolocation-!cn.yaml",
      behavior: "domain",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    cn_ip: {
      url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.yaml",
      path: "./ruleset/cn_ip.yaml",
      behavior: "ipcidr",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    telegram_ip: {
      url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.yaml",
      path: "./ruleset/telegram_ip.yaml",
      behavior: "ipcidr",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    google_ip: {
      url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/google.yaml",
      path: "./ruleset/google_ip.yaml",
      behavior: "ipcidr",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    bing: {
      url: "https://testingcf.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Bing/Bing.yaml",
      path: "./ruleset/bing.yaml",
      behavior: "classical",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    copilot: {
      url: "https://testingcf.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Copilot/Copilot.yaml",
      path: "./ruleset/copilot.yaml",
      behavior: "classical",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    claude: {
      url: "https://testingcf.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Claude/Claude.yaml",
      path: "./ruleset/claude.yaml",
      behavior: "classical",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    bard: {
      url: "https://testingcf.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/BardAI/BardAI.yaml",
      path: "./ruleset/bard.yaml",
      behavior: "classical",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    openai: {
      url: "https://testingcf.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/OpenAI/OpenAI.yaml",
      path: "./ruleset/openai.yaml",
      behavior: "classical",
      interval: 86400,
      format: "yaml",
      type: "http"
    },
    steam: {
      url: "https://testingcf.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Steam/Steam.yaml",
      path: "./ruleset/steam.yaml",
      behavior: "classical",
      interval: 86400,
      format: "yaml",
      type: "http"
    }
  });
  config["rules"] = [
    "RULE-SET,private,DIRECT",
    "RULE-SET,bing,AIGC",
    "RULE-SET,copilot,AIGC",
    "RULE-SET,bard,AIGC",
    "RULE-SET,openai,AIGC",
    "RULE-SET,claude,AIGC",
    "RULE-SET,steam,PROXY",
    "RULE-SET,telegram_domain,Telegram",
    "RULE-SET,telegram_ip,Telegram",
    "RULE-SET,google_domain,Google",
    "RULE-SET,google_ip,Google",
    "RULE-SET,geolocation-!cn,PROXY",
    "RULE-SET,cn_domain,DIRECT",
    "RULE-SET,cn_ip,DIRECT",
    "MATCH,PROXY"
  ];
}

function applyDnsLeakProtection(config) {
  if (!config["rule-providers"]) {
    config["rule-providers"] = {};
  }
  config["rule-providers"].prevent_dns_leak = {
    type: "http",
    interval: 86400,
    behavior: "domain",
    format: "text",
    url: "https://raw.githubusercontent.com/xishang0128/rules/main/clash%20or%20stash/prevent_dns_leak/prevent_dns_leak_domain.list"
  };
  if (!Array.isArray(config.rules)) {
    config.rules = [];
  }
  const matchRule = config.rules.find((rule) => rule.startsWith("MATCH"));
  const matchTarget = matchRule ? matchRule.split(",").pop() : null;
  if (matchTarget) {
    config.rules.unshift(`RULE-SET,prevent_dns_leak,${matchTarget}`);
  }
  if (!config.dns) {
    config.dns = {};
  }
  if (config.dns["enhanced-mode"] !== "fake-ip") {
    config.dns["enhanced-mode"] = "fake-ip";
  }
}

function applyChainFeatures(config) {
  if (!CHAIN_PROXY_CONFIG.enabled) {
    return;
  }
  const proxies = ensureProxyList(config);
  const jumpNodes = findJumpNodes(proxies);
  const externalNodes = normalizeExternalSSNodes(CHAIN_PROXY_CONFIG.externalSSNodes);
  const chainProxies = createChainProxies(jumpNodes, externalNodes);
  if (!chainProxies.length) {
    return;
  }
  mergeProxies(proxies, chainProxies);
  const groups = Array.isArray(config["proxy-groups"]) ? [...config["proxy-groups"]] : [];
  if (!CHAIN_PROXY_CONFIG.createChainForEachJump) {
    const jumpGroup = buildJumpGroup(jumpNodes);
    if (jumpGroup) {
      upsertGroup(groups, jumpGroup);
    }
  }
  const chainSelectGroup = buildChainSelectGroup(chainProxies);
  const chainAutoGroup = buildChainAutoGroup(chainProxies);
  upsertGroup(groups, chainAutoGroup);
  upsertGroup(groups, chainSelectGroup);
  appendProxyOption(groups, "PROXY", CHAIN_PROXY_CONFIG.chainGroupName);
  appendProxyOption(groups, "GLOBAL", CHAIN_PROXY_CONFIG.chainGroupName);
  config["proxy-groups"] = groups;
}

function main(config) {
  const next = config || {};
  applyBaseProfile(next);
  applyChainFeatures(next);
  applyDnsLeakProtection(next);
  return next;
}

