package com.bachelor.toolbox.task;

import com.bachelor.toolbox.audit.AuditService;
import com.bachelor.toolbox.project.AssessmentProjectService;
import com.bachelor.toolbox.project.ProjectAuthorizationService;
import com.bachelor.toolbox.target.TargetService;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

/** Requires graph prerequisites to succeed and serial waiting barriers to finish. */
@Service
public class WorkflowTaskDependencyScheduler {
  private static final Set<String> FAILED_TERMINALS =
      Set.of("FAILED", "TIMEOUT", "REJECTED", "CANCELLED", "SKIPPED");

  /** Matches the reason the drain itself writes when a prerequisite did not succeed. */
  static final String PREREQUISITE_NOT_COMPLETED = "PREREQUISITE_NOT_COMPLETED";
  private static final String REQUIRED_DEPENDENCY_TERMINAL = "等待前置任务完成";

  private final SecurityTaskRepository tasks;
  private final TaskExecutionService execution;
  private final AssessmentProjectService projects;
  private final TargetService targets;
  private final ProjectAuthorizationService authorization;
  private final TaskProgressEventService progressEvents;
  private final AuditService audit;
  private final ObjectMapper objectMapper;
  private final WorkflowRunRepository runs;
  private final ApplicationEventPublisher events;

  @Autowired
  public WorkflowTaskDependencyScheduler(
      SecurityTaskRepository tasks,
      TaskExecutionService execution,
      AssessmentProjectService projects,
      TargetService targets,
      ProjectAuthorizationService authorization,
      TaskProgressEventService progressEvents,
      AuditService audit,
      ObjectMapper objectMapper,
      WorkflowRunRepository runs,
      ApplicationEventPublisher events) {
    this.tasks = tasks;
    this.execution = execution;
    this.projects = projects;
    this.targets = targets;
    this.authorization = authorization;
    this.progressEvents = progressEvents;
    this.audit = audit;
    this.objectMapper = objectMapper;
    this.runs = runs;
    this.events = events;
  }

  WorkflowTaskDependencyScheduler(
      SecurityTaskRepository tasks,
      TaskExecutionService execution,
      AssessmentProjectService projects,
      TargetService targets,
      TaskProgressEventService progressEvents,
      AuditService audit,
      ObjectMapper objectMapper) {
    this(
        tasks,
        execution,
        projects,
        targets,
        null,
        progressEvents,
        audit,
        objectMapper,
        null,
        event -> {});
  }

  WorkflowTaskDependencyScheduler(
      SecurityTaskRepository tasks,
      TaskExecutionService execution,
      AssessmentProjectService projects,
      TargetService targets,
      TaskProgressEventService progressEvents,
      AuditService audit,
      ObjectMapper objectMapper,
      WorkflowRunRepository runs,
      ApplicationEventPublisher events) {
    this(
        tasks,
        execution,
        projects,
        targets,
        null,
        progressEvents,
        audit,
        objectMapper,
        runs,
        events);
  }

  @EventListener
  public void onTerminal(TaskTerminalEvent event) {
    // A terminal event means "re-evaluate dependents", never "run the finished task
    // again". Re-run the dependency drain synchronously on the completing thread
    // instead of pushing a job per task into the shared, bounded Spring executor;
    // drainBlockedTasks only activates BLOCKED dependents whose prerequisites
    // succeeded and leaves a failed-prerequisite successor SKIPPED.
    drainBlockedTasks();
  }

  @EventListener(ApplicationReadyEvent.class)
  public void recoverBlockedTasks() {
    drainBlockedTasks();
  }

  synchronized void drainBlockedTasks() {
    if (authorization == null) {
      drainBlockedTasksWithSystemAccess();
      return;
    }
    try {
      authorization.callWithSystemAccess(
          () -> {
            drainBlockedTasksWithSystemAccess();
            return null;
          });
    } catch (RuntimeException exception) {
      throw exception;
    } catch (Exception exception) {
      throw new IllegalStateException("工作流依赖调度授权上下文初始化失败", exception);
    }
  }

  private void drainBlockedTasksWithSystemAccess() {
    boolean changed;
    do {
      changed = false;
      for (SecurityTask task : tasks.findAllByStatusOrderByCreatedAtAsc("BLOCKED")) {
        if (!runCanExecute(task)) {
          cancelStopped(task);
          changed = true;
          continue;
        }
        List<Long> dependencyIds = dependencyIds(task);
        List<Long> successIds = task.getSuccessDependencyTaskIds() == null
            ? dependencyIds : parseDependencyIds(task.getSuccessDependencyTaskIds());
        Map<Long, SecurityTask> dependencies =
            tasks.findAllById(dependencyIds).stream()
                .collect(java.util.stream.Collectors.toMap(SecurityTask::getId, item -> item));
        if (!dependencyIds.containsAll(successIds)
            || dependencyIds.stream().anyMatch(id -> !dependencies.containsKey(id))) {
          skip(task, "工作流前置任务不存在", "MISSING_DEPENDENCY");
          changed = true;
          continue;
        }
        if (successIds.stream()
            .anyMatch(id -> FAILED_TERMINALS.contains(dependencies.get(id).getStatus()))) {
          skip(task, "前置工作流节点未成功，已跳过后继节点", "PREREQUISITE_NOT_COMPLETED");
          changed = true;
          continue;
        }
        if (dependencies.values().stream().allMatch(item ->
            "SUCCESS".equals(item.getStatus()) || FAILED_TERMINALS.contains(item.getStatus()))) {
          changed = activate(task) || changed;
        }
      }
      // A skipped successor must get another chance once its prerequisite was retried
      // successfully. The drain only walks BLOCKED rows, so without this the branch stays
      // "已跳过" forever after a successful retry and the step looks like it never ran.
      changed = requeueSkippedSuccessors() || changed;
    } while (changed);
  }

  /**
   * Revive successors that a failed prerequisite skipped, now that every dependency is terminal.
   *
   * <p>Only re-queues rows whose blocking prerequisite succeeded; a dependency that is still
   * failed or running leaves the row skipped, and the next drain decides again.
   */
  private boolean requeueSkippedSuccessors() {
    boolean changed = false;
    for (SecurityTask skipped :
        tasks.findAllByStatusOrderByCreatedAtAsc("SKIPPED")) {
      if (!PREREQUISITE_NOT_COMPLETED.equals(skipped.getTerminationReason())) continue;
      List<Long> dependencyIds = dependencyIds(skipped);
      if (dependencyIds.isEmpty()) continue;
      Map<Long, SecurityTask> dependencies =
          tasks.findAllById(dependencyIds).stream()
              .collect(java.util.stream.Collectors.toMap(SecurityTask::getId, item -> item));
      // A vanished or still-running dependency is not a reason to revive anything yet.
      if (dependencies.size() != dependencyIds.size()) continue;
      if (!dependencies.values().stream().allMatch(item ->
          "SUCCESS".equals(item.getStatus()) || FAILED_TERMINALS.contains(item.getStatus()))) {
        continue;
      }
      List<Long> successIds = skipped.getSuccessDependencyTaskIds() == null
          ? dependencyIds : parseDependencyIds(skipped.getSuccessDependencyTaskIds());
      if (successIds.stream()
          .anyMatch(id -> FAILED_TERMINALS.contains(dependencies.get(id).getStatus()))) {
        // Still genuinely blocked by a failed node: leave it skipped until that one is retried.
        continue;
      }
      if (requeue(skipped)) changed = true;
    }
    return changed;
  }

  private boolean requeue(SecurityTask skipped) {
    Instant now = Instant.now();
    if (tasks.requeueSkippedWorkflowTask(
            skipped.getId(), PREREQUISITE_NOT_COMPLETED, REQUIRED_DEPENDENCY_TERMINAL, now) != 1) {
      return false;
    }
    skipped.setStatus("BLOCKED");
    skipped.setTerminationReason(null);
    skipped.setFinishedAt(null);
    skipped.setErrorMessage(null);
    skipped.setProgress(0);
    skipped.setProgressMessage(REQUIRED_DEPENDENCY_TERMINAL);
    skipped.setProgressUpdatedAt(now);
    progressEvents.publish(skipped, "前置节点重试后重新排队");
    audit.record(
        "REQUEUE_WORKFLOW_TASK",
        "TASK",
        skipped.getId(),
        "workflowNodeId=" + skipped.getWorkflowNodeId(),
        "ACCEPTED");
    return true;
  }

  private boolean activate(SecurityTask task) {
    if (!runCanExecute(task)) {
      cancelStopped(task);
      return true;
    }
    try {
      projects.validateProjectTarget(task.getProjectId(), task.getTargetId());
      targets.getCurrentlyAuthorized(task.getTargetId(), task.getProjectId());
      Instant now = Instant.now();
      String message = "前置节点已完成，等待本地执行资源";
      // A stop/cancel may commit while authorization checks are in progress.
      // Never save the earlier BLOCKED snapshot over a new terminal state.
      if (tasks.activateBlockedWorkflowTask(task.getId(), message, now) != 1) return false;
      task.setStatus("PENDING");
      task.setProgressMessage(message);
      task.setProgressUpdatedAt(now);
      progressEvents.publish(task, "工作流依赖已满足");
      audit.record(
          "UNLOCK_WORKFLOW_TASK",
          "TASK",
          task.getId(),
          "workflowNodeId=" + task.getWorkflowNodeId(),
          "ACCEPTED");
      execution.executeAsync(task.getId());
      return true;
    } catch (RuntimeException ex) {
      skip(task, "授权或项目范围已变化，后继节点不再执行", "AUTHORIZATION_CHANGED");
      return true;
    }
  }

  private boolean runCanExecute(SecurityTask task) {
    if (task.getWorkflowRunId() == null || runs == null) return true;
    return runs
        .findById(task.getWorkflowRunId())
        .map(run -> "RUNNING".equals(run.getStatus()))
        .orElse(false);
  }

  private void cancelStopped(SecurityTask task) {
    task.setStatus("CANCELLED");
    task.setProgressMessage("工作流已停止，任务未执行");
    task.setProgressUpdatedAt(Instant.now());
    task.setTerminationReason("WORKFLOW_STOPPED");
    task.setFinishedAt(Instant.now());
    tasks.save(task);
    progressEvents.publish(task, "工作流已停止，任务未执行");
    audit.record(
        "CANCEL_WORKFLOW_TASK",
        "TASK",
        task.getId(),
        "workflowNodeId=" + task.getWorkflowNodeId(),
        "CANCELLED");
    events.publishEvent(new TaskTerminalEvent(task.getId()));
  }

  private void skip(SecurityTask task, String message, String reason) {
    task.setStatus("SKIPPED");
    task.setProgressMessage(message);
    task.setProgressUpdatedAt(Instant.now());
    task.setTerminationReason(reason);
    task.setFinishedAt(Instant.now());
    tasks.save(task);
    progressEvents.publish(task, message);
    audit.record(
        "SKIP_WORKFLOW_TASK",
        "TASK",
        task.getId(),
        "workflowNodeId=" + task.getWorkflowNodeId() + "; reason=" + reason,
        "SKIPPED");
    events.publishEvent(new TaskTerminalEvent(task.getId()));
  }

  private List<Long> dependencyIds(SecurityTask task) {
    return parseDependencyIds(task.getDependencyTaskIds());
  }

  private List<Long> parseDependencyIds(String json) {
    if (json == null || json.isBlank()) return List.of();
    try {
      List<Long> ids = objectMapper.readValue(json, new TypeReference<List<Long>>() {});
      if (ids == null || ids.stream().anyMatch(id -> id == null || id <= 0)) {
        return List.of(Long.MIN_VALUE);
      }
      return ids.stream().distinct().toList();
    } catch (Exception ex) {
      return List.of(Long.MIN_VALUE);
    }
  }
}
