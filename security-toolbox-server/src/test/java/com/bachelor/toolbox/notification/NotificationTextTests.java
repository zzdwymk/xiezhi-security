package com.bachelor.toolbox.notification;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class NotificationTextTests {
  @ParameterizedTest
  @ValueSource(strings = {"http_headers", "HTTP_HEADERS", "tcp_ports", "nmap_service_scan", "dir_scan",
      "nuclei_scan", "fscan_scan", "retrieve_project_context", "zap_fuzz"})
  void knownToolsHaveReadableChineseNames(String code) {
    assertThat(NotificationText.toolName(code, null)).containsPattern("[\\p{IsHan}]")
        .doesNotContain(code.toLowerCase());
  }

  @ParameterizedTest
  @ValueSource(strings = {"future_probe", "customScanner", "unknown", ""})
  void unknownOrMissingToolsNeverFallBackToTheirRawCodes(String code) {
    assertThat(NotificationText.toolName(code, null)).isEqualTo("安全检查");
  }

  @Test void registryNameIsPreferredOnlyWhenItIsReadableAndSafe() {
    assertThat(NotificationText.toolName("http_headers", "授权响应头检测")).isEqualTo("授权响应头检测");
    assertThat(NotificationText.toolName("http_headers", "http_headers")).isEqualTo("HTTP 安全响应头检查");
    assertThat(NotificationText.toolName("customScanner", "customScanner 扫描")).isEqualTo("安全检查 扫描");
    assertThat(NotificationText.toolName("customScanner", "customScanner")).isEqualTo("安全检查");
  }

  @Test void oldTaskScheduleStartupAndWorkflowPayloadsAreSanitized() {
    assertThat(NotificationText.text("http_headers · 任务 #4437：本地队列已满"))
        .isEqualTo("HTTP 安全响应头检查 · 任务 #4437：本地队列已满");
    assertThat(NotificationText.text("任务「customScanner」已标记为失败，请重试。"))
        .isEqualTo("任务「安全检查」已标记为失败，请重试。");
    assertThat(NotificationText.text("计划 #5（future-probe）：未知工具 future_probe"))
        .isEqualTo("计划 #5（安全检查）：未知工具 安全检查");
    assertThat(NotificationText.text("http_headers、nmap_service_scan、future_probe"))
        .isEqualTo("HTTP 安全响应头检查、Nmap 服务识别、安全检查");
    assertThat(NotificationText.text("customScanner")).isEqualTo("安全检查");
    assertThat(NotificationText.text("已跳过 2 个步骤（含受影响的后继步骤）：customScanner、http_headers。"))
        .isEqualTo("已跳过 2 个步骤（含受影响的后继步骤）：安全检查、HTTP 安全响应头检查。");
  }

  @Test void readableTextIsIdempotentAndPreservesUsefulDetails() {
    String text = "HTTP 安全响应头检查 · 任务 #4437：本地队列已满，请稍后重试。";
    assertThat(NotificationText.text(NotificationText.text(text))).isEqualTo(text);
    assertThat(NotificationText.text(null)).isEmpty();
  }
}
