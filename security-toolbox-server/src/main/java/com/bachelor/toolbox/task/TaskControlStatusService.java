package com.bachelor.toolbox.task;

import org.springframework.stereotype.Service;

/** Provides a read-only, user-facing view of task concurrency limits. */
@Service
public class TaskControlStatusService {
  private final SecurityTaskRepository tasks;
  private final TaskExecutionControlService control;
  private final int queueCapacity;

  public TaskControlStatusService(
      SecurityTaskRepository tasks,
      TaskExecutionControlService control) {
    this.tasks = tasks;
    this.control = control;
    // 0 means a persistent waiting queue, not a fixed-size in-memory task pool.
    this.queueCapacity = 0;
  }

  public TaskControlStatus snapshot() {
    return new TaskControlStatus(
        control.maxConcurrentTasks(),
        control.availableConcurrentSlots(),
        control.maxConcurrentTasksPerTarget(),
        queueCapacity,
        tasks.countByStatus("PENDING"),
        tasks.countByStatus("RUNNING"));
  }
}
