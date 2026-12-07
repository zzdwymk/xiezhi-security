package com.bachelor.toolbox.task;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.bachelor.toolbox.audit.AuditService;
import com.bachelor.toolbox.finding.FindingRepository;
import com.bachelor.toolbox.project.AssessmentProjectService;
import com.bachelor.toolbox.project.ProjectAuthorizationService;
import com.bachelor.toolbox.target.TargetService;
import com.bachelor.toolbox.tool.SecurityToolRegistry;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * PENDING is durable waiting work, not an abandoned executor. The RUNNING heartbeat sweep must
 * never scan or cancel it based on its creation/queue age, while genuine RUNNING zombies still
 * receive their terminal state and live/recently active workers remain protected.
 */
class TaskExecutionAbandonedPendingTests {
  private final SecurityTaskRepository taskRepository = mock(SecurityTaskRepository.class);
  private final FindingRepository findingRepository = mock(FindingRepository.class);
  private final TargetService targetService = mock(TargetService.class);
  private final AssessmentProjectService projectService = mock(AssessmentProjectService.class);
  private final SecurityToolRegistry registry = mock(SecurityToolRegistry.class);
  private final AuditService auditService = mock(AuditService.class);
  private final TaskSnapshotService snapshotService = mock(TaskSnapshotService.class);
  private final TaskProgressEventService progressEvents = mock(TaskProgressEventService.class);
  private final ProjectAuthorizationService authorization = mock(ProjectAuthorizationService.class);
  private final TaskExecutionControlService executionControl = new TaskExecutionControlService(1, 1);

  private TaskExecutionService service;

  @BeforeEach
  void setUp() {
    when(taskRepository.save(any(SecurityTask.class))).thenAnswer(inv -> inv.getArgument(0));
    when(taskRepository.findAllByStatusOrderByCreatedAtAsc("RUNNING")).thenReturn(List.of());
    service =
        new TaskExecutionService(
            taskRepository,
            findingRepository,
            targetService,
            projectService,
            registry,
            auditService,
            new ObjectMapper(),
            snapshotService,
            executionControl,
            progressEvents,
            authorization);
  }

  private SecurityTask pending(long id, Instant createdAt) {
    SecurityTask task = new SecurityTask();
    task.setId(id);
    task.setToolCode("nmap_service_scan");
    task.setStatus("PENDING");
    task.setCreatedAt(createdAt);
    task.setQueueEnteredAt(createdAt);
    task.setProgressMessage("等待本地执行资源");
    return task;
  }

  private void assertPendingUntouched(SecurityTask task) {
    assertThat(task.getStatus()).isEqualTo("PENDING");
    assertThat(task.getProgressMessage()).isEqualTo("等待本地执行资源");
    assertThat(task.getProgress()).isZero();
    assertThat(task.getTerminationReason()).isNull();
    assertThat(task.getErrorMessage()).isNull();
    assertThat(task.getFinishedAt()).isNull();
    assertThat(task.getTimeoutAt()).isNull();
    assertThat(task.getExecutionLog()).isNull();
    verify(taskRepository, never()).findAllByStatusOrderByCreatedAtAsc("PENDING");
  }

  @ParameterizedTest
  @ValueSource(longs = {0L, 30L, 300L, 259200L, 8640000L})
  void pendingTaskIsNeverScannedOrCancelledBasedOnAge(long ageSeconds) {
    SecurityTask waiting = pending(41L, Instant.now().minusSeconds(ageSeconds));
    when(taskRepository.findAllByStatusOrderByCreatedAtAsc("PENDING")).thenReturn(List.of(waiting));

    service.reapStaleRunningTasks();

    assertPendingUntouched(waiting);
    verify(taskRepository, never()).save(any(SecurityTask.class));
    verifyNoInteractions(auditService, progressEvents);
  }

  @Test
  void recentlyQueuedTaskIsLeftAlone() {
    SecurityTask fresh = pending(50L, Instant.now().minusSeconds(30));
    when(taskRepository.findAllByStatusOrderByCreatedAtAsc("PENDING")).thenReturn(List.of(fresh));

    service.reapStaleRunningTasks();

    assertPendingUntouched(fresh);
    verify(taskRepository, never()).save(any(SecurityTask.class));
  }

  @Test
  void staleRunningTaskWithLiveWorkerIsNotReaped() {
    Instant longAgo = Instant.now().minus(3, ChronoUnit.DAYS);
    SecurityTask live = pending(60L, longAgo);
    live.setStatus("RUNNING");
    live.setStartedAt(longAgo);
    live.setProgressUpdatedAt(longAgo);
    executionControl.registerWorker(60L, Thread.currentThread());
    try {
      when(taskRepository.findAllByStatusOrderByCreatedAtAsc("RUNNING")).thenReturn(List.of(live));

      service.reapStaleRunningTasks();

      assertThat(live.getStatus()).isEqualTo("RUNNING");
      assertThat(live.getTerminationReason()).isNull();
      assertThat(live.getErrorMessage()).isNull();
      assertThat(live.getFinishedAt()).isNull();
      verify(taskRepository, never()).save(any(SecurityTask.class));
      verify(taskRepository, never()).findAllByStatusOrderByCreatedAtAsc("PENDING");
    } finally {
      executionControl.clear(60L);
    }
  }

  @Test
  void oldPendingTaskWithFreshQueueTimestampIsNotCancelled() {
    SecurityTask queuedLate = pending(70L, Instant.now().minus(3, ChronoUnit.DAYS));
    Instant queuedAt = Instant.now().minusSeconds(10);
    queuedLate.setQueueEnteredAt(queuedAt);
    when(taskRepository.findAllByStatusOrderByCreatedAtAsc("PENDING")).thenReturn(List.of(queuedLate));

    service.reapStaleRunningTasks();

    assertPendingUntouched(queuedLate);
    assertThat(queuedLate.getQueueEnteredAt()).isEqualTo(queuedAt);
    assertThat(queuedLate.getQueueStartedAt()).isNull();
    verify(taskRepository, never()).save(any(SecurityTask.class));
  }

  @Test
  void scheduledSweepReapsStaleRunningTaskButLeavesOldPendingUntouched() {
    Instant longAgo = Instant.now().minus(3, ChronoUnit.DAYS);
    SecurityTask waiting = pending(80L, longAgo);
    SecurityTask zombie = pending(81L, longAgo);
    zombie.setStatus("RUNNING");
    zombie.setStartedAt(longAgo);
    zombie.setProgressUpdatedAt(longAgo);
    zombie.setAuthorizationSnapshotHash("authorization-hash");
    when(taskRepository.findAllByStatusOrderByCreatedAtAsc("RUNNING")).thenReturn(List.of(zombie));
    when(taskRepository.findAllByStatusOrderByCreatedAtAsc("PENDING")).thenReturn(List.of(waiting));

    service.reapStaleRunningTasks();

    assertPendingUntouched(waiting);
    assertThat(zombie.getStatus()).isEqualTo("TIMEOUT");
    assertThat(zombie.getTerminationReason()).isEqualTo("ZOMBIE_REAPED");
    assertThat(zombie.getErrorMessage()).isNotBlank();
    assertThat(zombie.getProgressMessage()).isEqualTo(zombie.getErrorMessage());
    assertThat(zombie.getFinishedAt()).isNotNull();
    assertThat(zombie.getTimeoutAt()).isNotNull();
    assertThat(zombie.getExecutionLog()).contains("僵尸任务回收");
    verify(taskRepository).save(zombie);
    verify(taskRepository, never()).save(waiting);
    verify(progressEvents).publish(zombie, null);
    verify(auditService).record("EXECUTE_TOOL", "TASK", 81L, zombie.getErrorMessage(),
        "TIMEOUT", 81L, "authorization-hash");
  }

  @Test
  void recentRunningHeartbeatProtectsTheWorkerEvenWhenItsTaskIsOld() {
    Instant longAgo = Instant.now().minus(3, ChronoUnit.DAYS);
    SecurityTask active = pending(90L, longAgo);
    active.setStatus("RUNNING");
    active.setStartedAt(longAgo);
    active.setProgressUpdatedAt(Instant.now().minusSeconds(30));
    when(taskRepository.findAllByStatusOrderByCreatedAtAsc("RUNNING")).thenReturn(List.of(active));

    service.reapStaleRunningTasks();

    assertThat(active.getStatus()).isEqualTo("RUNNING");
    assertThat(active.getTerminationReason()).isNull();
    assertThat(active.getErrorMessage()).isNull();
    assertThat(active.getFinishedAt()).isNull();
    verify(taskRepository, never()).save(any(SecurityTask.class));
    verify(taskRepository, never()).findAllByStatusOrderByCreatedAtAsc("PENDING");
  }
}
