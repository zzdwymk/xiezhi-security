package com.bachelor.toolbox.notification;

import com.bachelor.toolbox.task.SecurityTask;
import com.bachelor.toolbox.tool.SecurityToolRegistry;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Set;
import org.springframework.stereotype.Service;

@Service
public class TaskNotificationPublisher {
  private static final Set<String> TERMINAL = Set.of("SUCCESS", "FAILED", "TIMEOUT", "REJECTED");
  private final NotificationService notifications;
  private final SecurityToolRegistry tools;

  @org.springframework.beans.factory.annotation.Autowired
  public TaskNotificationPublisher(NotificationService notifications, SecurityToolRegistry tools) {
    this.notifications = notifications;
    this.tools = tools;
  }

  public TaskNotificationPublisher(NotificationService notifications) {
    this(notifications, (SecurityToolRegistry) null);
  }

  public TaskNotificationPublisher(NotificationService notifications, ObjectMapper mapper) {
    this(notifications);
  }

  public void publish(SecurityTask task) {
    if (task.getWorkflowRunId() != null || !TERMINAL.contains(task.getStatus())) return;
    String label = switch (task.getStatus()) {
      case "SUCCESS" -> "已完成";
      case "TIMEOUT" -> "执行超时";
      case "REJECTED" -> "未能进入执行队列";
      default -> "执行失败";
    };
    boolean success = "SUCCESS".equals(task.getStatus());
    String toolName = toolName(task.getToolCode());
    String detail = success ? "检测结果已保存" : task.getErrorMessage();
    if (detail != null && task.getToolCode() != null && !task.getToolCode().isBlank()) {
      detail = detail.replace(task.getToolCode(), toolName);
    }
    notifications.publish("task:" + task.getId() + ":" + task.getStatus(), task.getProjectId(),
        false, "task", success ? "success" : "error", "安全任务" + label,
        toolName + " · 任务 #" + task.getId() + "：" + NotificationText.text(detail == null ? label : detail),
        "/tasks?taskId=" + task.getId(), notifications.findingSeverities(java.util.List.of(task.getId())));
  }

  private String toolName(String code) {
    if (tools != null) {
      try {
        return NotificationText.toolName(code, tools.require(code).displayName());
      } catch (RuntimeException ignored) {
        // Removed or unknown tools must not turn a notification into a failure or expose their code.
      }
    }
    return NotificationText.toolName(code, null);
  }
}
