package com.bachelor.toolbox.notification;

import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Presentation-only labels. Never rewrite event identities, routes or execution tool codes. */
final class NotificationText {
  private static final String GENERIC_TOOL = "安全检查";
  private static final Map<String, String> TOOL_NAMES = Map.ofEntries(
      Map.entry("retrieve_project_context", "项目资料检索"),
      Map.entry("tcp_ports", "TCP 端口探测"),
      Map.entry("nmap_service_scan", "Nmap 服务识别"),
      Map.entry("http_headers", "HTTP 安全响应头检查"),
      Map.entry("http_security_check", "HTTP 常见漏洞检查"),
      Map.entry("tls_config", "TLS 基础配置检查"),
      Map.entry("site_crawl", "站点链接爬取与信息收集"),
      Map.entry("nuclei_scan", "Nuclei 通用漏洞扫描"),
      Map.entry("afrog_scan", "Afrog PoC 扫描"),
      Map.entry("xray_scan", "Xray PoC 扫描"),
      Map.entry("zap_scan", "OWASP ZAP 主动扫描"),
      Map.entry("zap_fuzz", "ZAP 单次参数变异验证"),
      Map.entry("sqlmap_scan", "sqlmap SQL 注入检测"),
      Map.entry("dir_scan", "授权目录/路径枚举"),
      Map.entry("fscan_scan", "fscan 主机快速扫描"),
      Map.entry("msf_scan", "Metasploit 模块执行"));
  private static final Pattern CODE = Pattern.compile(
      "(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*_[A-Za-z0-9_]*(?![A-Za-z0-9_])");
  private static final Pattern TASK_PREFIX = Pattern.compile(
      "([A-Za-z_][A-Za-z0-9_.-]*)([ \\t]*[·•][ \\t]*任务[ \\t]*#?[ \\t]*\\d+)");
  private static final Pattern QUOTED_TOOL = Pattern.compile(
      "((?:任务|步骤|工具)[「“【])([A-Za-z_][A-Za-z0-9_.-]*)([」”】])");
  private static final Pattern SCHEDULE_TOOL = Pattern.compile(
      "((?:计划|任务)\\s*#\\s*\\d+\\s*[（(])([A-Za-z_][A-Za-z0-9_.-]*)([）)])");
  private static final Pattern CHINESE = Pattern.compile("[\\p{IsHan}]");
  private static final Pattern CODE_VALUE = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]*");
  private static final Pattern STEP_LIST = Pattern.compile(
      "(步骤(?:[（(][^）)\\r\\n]*[）)])?[：:])([^。\\r\\n]*)");

  private NotificationText() {}

  static String toolName(String code, String providedName) {
    String value = Objects.toString(code, "").trim();
    String fallback = TOOL_NAMES.getOrDefault(value.toLowerCase(Locale.ROOT), GENERIC_TOOL);
    String name = Objects.toString(providedName, "").trim();
    // A registry's readable name is authoritative; stale/raw or unlocalized names are not.
    if (!name.equalsIgnoreCase(value) && CHINESE.matcher(name).find()) {
      return text(value.isEmpty() ? name : name.replace(value, fallback));
    }
    return fallback;
  }

  static String text(String value) {
    String result = Objects.toString(value, "");
    if (CODE_VALUE.matcher(result.trim()).matches()) return toolName(result, null);
    result = TASK_PREFIX.matcher(result).replaceAll(match ->
        Matcher.quoteReplacement(toolName(match.group(1), null) + match.group(2)));
    result = QUOTED_TOOL.matcher(result).replaceAll(match ->
        Matcher.quoteReplacement(match.group(1) + toolName(match.group(2), null) + match.group(3)));
    result = SCHEDULE_TOOL.matcher(result).replaceAll(match ->
        Matcher.quoteReplacement(match.group(1) + toolName(match.group(2), null) + match.group(3)));
    result = STEP_LIST.matcher(result).replaceAll(match -> Matcher.quoteReplacement(match.group(1)
        + java.util.Arrays.stream(match.group(2).split("[、,，]")).map(NotificationText::text)
            .collect(java.util.stream.Collectors.joining("、"))));
    return CODE.matcher(result).replaceAll(match ->
        Matcher.quoteReplacement(toolName(match.group(), null)));
  }
}
