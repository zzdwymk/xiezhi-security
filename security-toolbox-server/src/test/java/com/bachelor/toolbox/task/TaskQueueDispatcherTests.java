package com.bachelor.toolbox.task;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.bachelor.toolbox.audit.AuditService;
import com.bachelor.toolbox.finding.FindingRepository;
import com.bachelor.toolbox.project.AssessmentProjectService;
import com.bachelor.toolbox.target.TargetService;
import com.bachelor.toolbox.tool.SecurityToolRegistry;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class TaskQueueDispatcherTests {
  @Test void reservationIsActiveBeforeAWorkerStartsAndCancellationDoesNotLeakState() {
    TaskExecutionControlService control = new TaskExecutionControlService(2, 1);
    try (var permit = control.tryAcquire(42L, 1L)) {
      assertThat(permit).isNotNull();
      assertThat(control.hasActiveWorker(42L)).isTrue();
      control.requestCancellation(42L);
      assertThat(control.isCancellationRequested(42L)).isTrue();
      assertThat(control.tryAcquire(43L, 1L)).isNull();
      assertThat(control.availableConcurrentSlots()).isEqualTo(1);
    }
    assertThat(control.hasActiveWorker(42L)).isFalse();
    assertThat(control.isCancellationRequested(42L)).isFalse();
    assertThat(control.availableConcurrentSlots()).isEqualTo(2);
    assertThat(control.trackedTargets()).isZero();
  }

  @Test void cancelledClaimDoesNotInitializeOrExecuteAndAlwaysReturnsTheReservedPermit() {
    SecurityTaskRepository tasks = mock(SecurityTaskRepository.class);
    SecurityToolRegistry tools = mock(SecurityToolRegistry.class);
    TaskExecutionControlService control = new TaskExecutionControlService(2, 1);
    SecurityTask cancelled = new SecurityTask();
    cancelled.setId(42L);
    cancelled.setTargetId(1L);
    cancelled.setStatus("CANCELLED");
    cancelled.setQueueClaimKey("claim");
    when(tasks.findById(42L)).thenReturn(Optional.of(cancelled));
    TaskExecutionService execution = new TaskExecutionService(tasks, mock(FindingRepository.class),
        mock(TargetService.class), mock(AssessmentProjectService.class), tools, mock(AuditService.class),
        new ObjectMapper(), mock(TaskSnapshotService.class), control, mock(TaskProgressEventService.class));
    var permit = control.tryAcquire(42L, 1L);
    execution.executeQueuedTask(42L, "claim", permit);
    verify(tools, never()).require(any());
    verify(tasks, never()).save(any());
    assertThat(cancelled.getStatus()).isEqualTo("CANCELLED");
    assertThat(control.availableConcurrentSlots()).isEqualTo(2);
    assertThat(control.hasActiveWorker(42L)).isFalse();
  }

  @Test void queueStatusReportsPersistentWaitingRatherThanTheSharedAsyncPoolCapacity() {
    SecurityTaskRepository tasks = mock(SecurityTaskRepository.class);
    when(tasks.countByStatus("PENDING")).thenReturn(1200L);
    TaskControlStatus status = new TaskControlStatusService(tasks, new TaskExecutionControlService(3, 2)).snapshot();
    assertThat(status.queueCapacity()).isZero();
    assertThat(status.pendingTasks()).isEqualTo(1200L);
    assertThat(status.maxConcurrentTasks()).isEqualTo(3);
  }
}
