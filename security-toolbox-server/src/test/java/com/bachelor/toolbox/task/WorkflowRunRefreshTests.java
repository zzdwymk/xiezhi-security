package com.bachelor.toolbox.task;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.bachelor.toolbox.ai.AgentWorkflowSpecService;
import com.bachelor.toolbox.audit.AuditService;
import com.bachelor.toolbox.dependency.DependencyDetectionService;
import com.bachelor.toolbox.project.AssessmentProjectService;
import com.bachelor.toolbox.target.PortRangeParser;
import com.bachelor.toolbox.target.TargetService;
import com.bachelor.toolbox.target.WebTargetResolver;
import com.bachelor.toolbox.tool.ScannerPocSelectionService;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.scheduling.annotation.Async;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/** Terminal hints use the independent dispatcher, not the shared Spring async queue. */
class WorkflowRunRefreshTests {
  private final WorkflowRunRepository runs = mock(WorkflowRunRepository.class);
  private final SecurityTaskRepository tasks = mock(SecurityTaskRepository.class);
  private WorkflowRunService service;

  @BeforeEach
  void setUp() {
    service = new WorkflowRunService(
        runs, tasks, mock(TaskService.class), mock(AgentWorkflowSpecService.class),
        mock(AssessmentProjectService.class), mock(TargetService.class),
        mock(DependencyDetectionService.class), mock(ScannerPocSelectionService.class),
        mock(AuditService.class), new ObjectMapper(), mock(WorkflowRunStopTransactionService.class),
        mock(WebTargetResolver.class), new PortRangeParser(), 65535, 65535);
    when(runs.findRunIdsForTaskIds(any())).thenReturn(List.of());
    when(runs.findActiveRunIds()).thenReturn(List.of());
    when(runs.save(any(WorkflowRun.class))).thenAnswer(invocation -> invocation.getArgument(0));
  }

  @Test
  void listenerOnlyCoalescesIdsAndRefreshUsesAnIndependentTransaction() throws Exception {
    service.onTaskTerminal(new TaskTerminalEvent(2L));
    service.onTaskTerminal(new TaskTerminalEvent(1L));
    service.onTaskTerminal(new TaskTerminalEvent(2L));
    service.onTaskTerminal(new TaskTerminalEvent(null));
    service.onTaskTerminal(new TaskTerminalEvent(-1L));
    service.onTaskTerminal(null);
    verifyNoInteractions(runs, tasks);

    service.refreshQueuedRuns(false);
    service.refreshQueuedRuns(false);

    verify(runs).findRunIdsForTaskIds(List.of(1L, 2L));
    verify(runs, never()).findActiveRunIds();
    verifyNoInteractions(tasks);
    var listener = WorkflowRunService.class.getDeclaredMethod("onTaskTerminal", TaskTerminalEvent.class);
    assertThat(listener.isAnnotationPresent(Async.class)).isFalse();
    assertThat(listener.isAnnotationPresent(Transactional.class)).isFalse();
    var refresh = WorkflowRunService.class.getDeclaredMethod("refreshQueuedRuns", boolean.class);
    assertThat(refresh.getAnnotation(Transactional.class).propagation()).isEqualTo(Propagation.REQUIRES_NEW);
  }

  @Test
  void severalTasksInOneRunOnlyAcquireOneRunLockAndPublishOneCompletion() {
    WorkflowRun run = run(42L, "RUNNING");
    SecurityTask first = task(1L, "SUCCESS"), second = task(2L, "SUCCESS");
    when(runs.findRunIdsForTaskIds(List.of(1L, 2L))).thenReturn(List.of(42L, 42L));
    when(runs.findByIdForUpdate(42L)).thenReturn(Optional.of(run));
    when(tasks.findAllByWorkflowRunIdOrderByCreatedAtAsc(42L)).thenReturn(List.of(first, second));
    var notifications = mock(com.bachelor.toolbox.notification.NotificationService.class);
    when(notifications.findingSeverities(List.of(1L, 2L))).thenReturn(List.of("HIGH"));
    service.setNotifications(notifications);
    service.onTaskTerminal(new TaskTerminalEvent(2L));
    service.onTaskTerminal(new TaskTerminalEvent(1L));
    service.onTaskTerminal(new TaskTerminalEvent(1L));

    service.refreshQueuedRuns(false);

    assertThat(run.getStatus()).isEqualTo("COMPLETED");
    verify(runs).findByIdForUpdate(42L);
    verify(tasks).findAllByWorkflowRunIdOrderByCreatedAtAsc(42L);
    verify(notifications).publish(
        org.mockito.ArgumentMatchers.eq("workflow:42:COMPLETED"), org.mockito.ArgumentMatchers.eq(7L),
        org.mockito.ArgumentMatchers.eq(false), org.mockito.ArgumentMatchers.eq("workflow"),
        org.mockito.ArgumentMatchers.eq("success"), any(), any(),
        org.mockito.ArgumentMatchers.eq("/workflow?runId=42"), org.mockito.ArgumentMatchers.eq(List.of("HIGH")));
    verify(tasks, never()).findById(anyLong());
  }

  @Test
  void periodicReconciliationRecoversMissingHintsAndRespectsStoppingAndLockOrder() {
    WorkflowRun running = run(42L, "RUNNING"), stopping = run(7L, "STOPPING");
    when(runs.findActiveRunIds()).thenReturn(List.of(42L, 7L, 42L));
    when(runs.findByIdForUpdate(42L)).thenReturn(Optional.of(running));
    when(runs.findByIdForUpdate(7L)).thenReturn(Optional.of(stopping));
    when(tasks.findAllByWorkflowRunIdOrderByCreatedAtAsc(42L)).thenReturn(List.of(task(1L, "SUCCESS")));
    when(tasks.findAllByWorkflowRunIdOrderByCreatedAtAsc(7L)).thenReturn(List.of(task(2L, "CANCELLED")));

    service.refreshQueuedRuns(true);

    assertThat(running.getStatus()).isEqualTo("COMPLETED");
    assertThat(stopping.getStatus()).isEqualTo("STOPPED");
    ArgumentCaptor<Long> ids = ArgumentCaptor.forClass(Long.class);
    verify(runs, times(2)).findByIdForUpdate(ids.capture());
    assertThat(ids.getAllValues()).containsExactly(7L, 42L);
    verify(runs, never()).findRunIdsForTaskIds(any());
  }

  @Test
  void refreshFailureRetainsItsHintsForTheNextTick() {
    service.onTaskTerminal(new TaskTerminalEvent(1L));
    when(runs.findRunIdsForTaskIds(List.of(1L))).thenReturn(List.of(42L));
    when(runs.findByIdForUpdate(42L)).thenThrow(new IllegalStateException("database temporarily unavailable"));

    assertThatThrownBy(() -> service.refreshQueuedRuns(false)).hasMessageContaining("temporarily unavailable");

    WorkflowRun recovered = run(42L, "RUNNING");
    doReturn(Optional.of(recovered)).when(runs).findByIdForUpdate(42L);
    when(tasks.findAllByWorkflowRunIdOrderByCreatedAtAsc(42L)).thenReturn(List.of(task(1L, "SUCCESS")));
    service.refreshQueuedRuns(false);

    assertThat(recovered.getStatus()).isEqualTo("COMPLETED");
    verify(runs, times(2)).findRunIdsForTaskIds(List.of(1L));
  }

  @Test
  void rollbackAfterTheMethodReturnsRestoresHintsWithoutDiscardingNewEvents() {
    service.onTaskTerminal(new TaskTerminalEvent(1L));
    beginSynchronization();
    try {
      service.refreshQueuedRuns(false);
      service.onTaskTerminal(new TaskTerminalEvent(2L));
      completeSynchronization(TransactionSynchronization.STATUS_ROLLED_BACK);
    } finally {
      endSynchronization();
    }
    service.refreshQueuedRuns(false);

    verify(runs).findRunIdsForTaskIds(List.of(1L));
    verify(runs).findRunIdsForTaskIds(List.of(1L, 2L));
  }

  @Test
  void rollbackOfPeriodicReconciliationIsRetriedEvenWithoutTaskHints() {
    beginSynchronization();
    try {
      service.refreshQueuedRuns(true);
      completeSynchronization(TransactionSynchronization.STATUS_ROLLED_BACK);
    } finally {
      endSynchronization();
    }
    service.refreshQueuedRuns(false);

    verify(runs, times(2)).findActiveRunIds();
    verify(runs, never()).findRunIdsForTaskIds(any());
  }

  @Test
  void committedHintsAreAcknowledgedAndDoNotPollAgainWithoutNewWork() {
    service.onTaskTerminal(new TaskTerminalEvent(1L));
    beginSynchronization();
    try {
      service.refreshQueuedRuns(false);
      completeSynchronization(TransactionSynchronization.STATUS_COMMITTED);
    } finally {
      endSynchronization();
    }
    service.refreshQueuedRuns(false);

    verify(runs).findRunIdsForTaskIds(List.of(1L));
    verify(runs, never()).findActiveRunIds();
  }

  @Test
  void hintsArrivingDuringRefreshRemainQueued() {
    service.onTaskTerminal(new TaskTerminalEvent(1L));
    when(runs.findRunIdsForTaskIds(List.of(1L))).thenAnswer(invocation -> {
      service.onTaskTerminal(new TaskTerminalEvent(2L));
      return List.of();
    });

    service.refreshQueuedRuns(false);
    service.refreshQueuedRuns(false);

    verify(runs).findRunIdsForTaskIds(List.of(1L));
    verify(runs).findRunIdsForTaskIds(List.of(2L));
  }

  @Test
  @SuppressWarnings({"rawtypes", "unchecked"})
  void largeHintBacklogUsesBoundedIdQueriesRatherThanOneUnboundedInClause() {
    for (long id = 600; id > 0; id--) service.onTaskTerminal(new TaskTerminalEvent(id));
    service.refreshQueuedRuns(false);
    service.refreshQueuedRuns(false);
    service.refreshQueuedRuns(false);
    service.refreshQueuedRuns(false);

    ArgumentCaptor<Collection<Long>> batches = ArgumentCaptor.forClass((Class) Collection.class);
    verify(runs, times(3)).findRunIdsForTaskIds(batches.capture());
    assertThat(batches.getAllValues().stream().map(Collection::size).toList()).containsExactly(256, 256, 88);
    assertThat(batches.getAllValues().stream().flatMap(Collection::stream).toList())
        .hasSize(600).doesNotHaveDuplicates().isSorted();
  }

  @Test
  void missingClearedAndAlreadyStoppedRunsAreNotRevived() {
    WorkflowRun cleared = run(7L, "RUNNING");
    cleared.setClearedAt(java.time.Instant.now());
    WorkflowRun stopped = run(42L, "STOPPED");
    when(runs.findRunIdsForTaskIds(List.of(1L))).thenReturn(List.of(7L, 42L, 99L));
    when(runs.findByIdForUpdate(7L)).thenReturn(Optional.of(cleared));
    when(runs.findByIdForUpdate(42L)).thenReturn(Optional.of(stopped));
    when(runs.findByIdForUpdate(99L)).thenReturn(Optional.empty());
    service.onTaskTerminal(new TaskTerminalEvent(1L));

    service.refreshQueuedRuns(false);

    verify(runs, never()).save(any());
    verifyNoInteractions(tasks);
    assertThat(stopped.getStatus()).isEqualTo("STOPPED");
  }

  private static void beginSynchronization() {
    TransactionSynchronizationManager.setActualTransactionActive(true);
    TransactionSynchronizationManager.initSynchronization();
  }

  private static void completeSynchronization(int status) {
    TransactionSynchronizationManager.getSynchronizations().forEach(sync -> sync.afterCompletion(status));
  }

  private static void endSynchronization() {
    TransactionSynchronizationManager.clearSynchronization();
    TransactionSynchronizationManager.setActualTransactionActive(false);
  }

  private static WorkflowRun run(long id, String status) {
    WorkflowRun run = new WorkflowRun();
    run.setId(id);
    run.setProjectId(7L);
    run.setStatus(status);
    return run;
  }

  private static SecurityTask task(long id, String status) {
    SecurityTask task = new SecurityTask();
    task.setId(id);
    task.setStatus(status);
    return task;
  }
}
