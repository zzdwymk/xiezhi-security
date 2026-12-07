// Presentation-only guard for stale renderer/IPC payloads. Keys, routes and policy
// fields remain private protocol data and must never be rewritten for display.
const TOOL_NAMES = Object.freeze({
  retrieve_project_context: "项目资料检索",
  tcp_ports: "TCP 端口探测",
  nmap_service_scan: "Nmap 服务识别",
  http_headers: "HTTP 安全响应头检查",
  http_security_check: "HTTP 常见漏洞检查",
  tls_config: "TLS 基础配置检查",
  site_crawl: "站点链接爬取与信息收集",
  nuclei_scan: "Nuclei 通用漏洞扫描",
  afrog_scan: "Afrog PoC 扫描",
  xray_scan: "Xray PoC 扫描",
  zap_scan: "OWASP ZAP 主动扫描",
  zap_fuzz: "ZAP 单次参数变异验证",
  sqlmap_scan: "sqlmap SQL 注入检测",
  dir_scan: "授权目录/路径枚举",
  fscan_scan: "fscan 主机快速扫描",
  msf_scan: "Metasploit 模块执行",
});

function notificationToolLabel(value) {
  const code = String(value || "").trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(TOOL_NAMES, code) ? TOOL_NAMES[code] : "安全检查";
}

function notificationText(value) {
  const text = String(value || "");
  if (/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(text.trim())) return notificationToolLabel(text);
  return text
    .replace(/([A-Za-z_][A-Za-z0-9_.-]*)([ \t]*[·•][ \t]*任务[ \t]*#?[ \t]*\d+)/g,
      (_match, code, suffix) => notificationToolLabel(code) + suffix)
    .replace(/((?:任务|步骤|工具)[「“【])([A-Za-z_][A-Za-z0-9_.-]*)([」”】])/g,
      (_match, prefix, code, suffix) => prefix + notificationToolLabel(code) + suffix)
    .replace(/((?:计划|任务)\s*#\s*\d+\s*[（(])([A-Za-z_][A-Za-z0-9_.-]*)([）)])/g,
      (_match, prefix, code, suffix) => prefix + notificationToolLabel(code) + suffix)
    .replace(/(步骤(?:[（(][^）)\r\n]*[）)])?[：:])([^。\r\n]*)/g,
      (_match, prefix, labels) => prefix + labels.split(/[、,，]/).map(notificationText).join("、"))
    .replace(/(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*_[A-Za-z0-9_]*(?![A-Za-z0-9_])/g,
      code => notificationToolLabel(code));
}

module.exports = { notificationToolLabel, notificationText };
