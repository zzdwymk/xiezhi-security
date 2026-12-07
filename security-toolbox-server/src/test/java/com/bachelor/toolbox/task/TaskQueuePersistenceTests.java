package com.bachelor.toolbox.task;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Real database claims and real bounded workers; no security tool or network request runs. */
@DataJpaTest(showSql = false, properties = {
    "spring.datasource.url=jdbc:h2:mem:durable-task-queue;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000",
    "spring.jpa.hibernate.ddl-auto=create-drop"
})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class TaskQueuePersistenceTests {
  @Autowired SecurityTaskRepository tasks;
  @Autowired org.springframework.transaction.PlatformTransactionManager transactions;
  private TaskQueueDispatcher queue;
  private TaskExecutionControlService control;
  private final TaskExecutionService execution = mock(TaskExecutionService.class);
  private CountDownLatch release;

  @BeforeEach void setup() { tasks.deleteAllInBatch(); }
  @AfterEach void cleanup() {
    if (release != null) release.countDown();
    if (queue != null) queue.shutdown();
  }

  private TaskQueueDispatcher queue(int global, int perTarget) {
    control = new TaskExecutionControlService(global, perTarget);
    queue = new TaskQueueDispatcher(tasks, control, execution,
        mock(WorkflowTaskDependencyScheduler.class), mock(WorkflowRunService.class), 100, true);
    return queue;
  }

  private SecurityTask pending(long targetId) {
    SecurityTask task = new SecurityTask();
    task.setTargetId(targetId);
    task.setProjectId(1L);
    task.setToolCode("http_headers");
    task.setStatus("PENDING");
    task.setProgressMessage("等待本地执行资源");
    task.setQueueEnteredAt(Instant.now());
    task.setRequestJson("{}");
    return task;
  }

  @Test void failedOrdinaryCreateAndAuditRollbackCannotLeaveAQueuedTask() throws Exception {
    var audit = mock(com.bachelor.toolbox.audit.AuditService.class);
    var targets = mock(com.bachelor.toolbox.target.TargetService.class);
    var registry = mock(com.bachelor.toolbox.tool.SecurityToolRegistry.class);
    var target = new com.bachelor.toolbox.target.AuthorizedTarget();
    target.setId(1L);
    target.setTargetType("URL");
    target.setTargetValue("http://127.0.0.1");
    target.setAllowedPorts("80");
    org.mockito.Mockito.when(targets.getCurrentlyAuthorized(1L, 1L)).thenReturn(target);
    org.mockito.Mockito.when(registry.require("http_headers"))
        .thenReturn(mock(com.bachelor.toolbox.tool.SecurityTool.class));
    org.mockito.Mockito.doThrow(new com.bachelor.toolbox.common.ApiException("audit unavailable"))
        .when(audit).record(any(), any(), any(), any(), any());
    var creation = new TaskService(tasks, targets, registry, execution, audit, new ObjectMapper(),
        mock(TaskSnapshotService.class), new TaskExecutionControlService(3, 1),
        mock(com.bachelor.toolbox.project.AssessmentProjectService.class), mock(TaskProgressEventService.class));
    ReflectionTestUtils.setField(creation, "transactionManager", transactions);
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> creation.create(
        new CreateTaskRequest(1L, 1L, "http_headers", java.util.Map.of())))
        .isInstanceOf(com.bachelor.toolbox.common.ApiException.class).hasMessage("audit unavailable");
    assertThat(tasks.count()).isZero();
    org.mockito.Mockito.verify(execution, org.mockito.Mockito.never()).executeAsync(any());
  }

  @Test void hundredsOfCommittedTasksWaitAndDrainWithoutTheOldFiftyTaskRejection() throws Exception {
    int total = 257;
    List<SecurityTask> backlog = new ArrayList<>();
    for (int i = 0; i < total; i++) backlog.add(pending(i + 1));
    tasks.saveAllAndFlush(backlog);
    queue(3, 1);
    release = new CountDownLatch(1);
    CountDownLatch started = new CountDownLatch(3);
    AtomicInteger active = new AtomicInteger();
    AtomicInteger maximum = new AtomicInteger();
    AtomicInteger completed = new AtomicInteger();
    Set<Long> executed = ConcurrentHashMap.newKeySet();
    doAnswer(invocation -> {
      Long id = invocation.getArgument(0);
      String claim = invocation.getArgument(1);
      assertThat(Thread.currentThread().getName()).startsWith("security-task-worker-");
      assertThat(executed.add(id)).as("each persisted task runs once").isTrue();
      int concurrent = active.incrementAndGet();
      maximum.accumulateAndGet(concurrent, Math::max);
      started.countDown();
      try {
        assertThat(release.await(10, TimeUnit.SECONDS)).isTrue();
        SecurityTask task = tasks.findById(id).orElseThrow();
        assertThat(task.getQueueClaimKey()).isEqualTo(claim);
        assertThat(task.getStatus()).isEqualTo("RUNNING");
        task.setStatus("SUCCESS");
        task.setQueueClaimKey(null);
        task.setFinishedAt(Instant.now());
        tasks.saveAndFlush(task);
        completed.incrementAndGet();
      } finally { active.decrementAndGet(); }
      return null;
    }).when(execution).executeQueuedTask(anyLong(), anyString(), any());

    // No enqueue hint is sent: startup/recovery discovers the committed backlog.
    queue.start();
    assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
    assertThat(tasks.countByStatus("PENDING")).isEqualTo(total - 3);
    assertThat(tasks.countByStatus("RUNNING")).isEqualTo(3);
    assertThat(control.availableConcurrentSlots()).isZero();
    release.countDown();
    await().atMost(Duration.ofSeconds(20)).until(() -> completed.get() == total
        && control.availableConcurrentSlots() == 3);
    assertThat(maximum.get()).isEqualTo(3);
    assertThat(executed).hasSize(total);
    assertThat(tasks.countByStatus("PENDING")).isZero();
    assertThat(tasks.countByStatus("REJECTED")).isZero();
    assertThat(control.trackedTargets()).isZero();
  }

  @Test void aBusyTargetDoesNotBlockEligibleTargetsBeyondTheFirstProjectionPage() throws Exception {
    List<SecurityTask> backlog = new ArrayList<>();
    for (int i = 0; i < 128; i++) backlog.add(pending(1));
    SecurityTask eligible = pending(2);
    backlog.add(eligible);
    tasks.saveAllAndFlush(backlog);
    queue(2, 1);
    CountDownLatch ran = new CountDownLatch(1);
    doAnswer(invocation -> {
      SecurityTask task = tasks.findById(invocation.getArgument(0)).orElseThrow();
      assertThat(task.getTargetId()).isEqualTo(2L);
      task.setStatus("SUCCESS");
      task.setQueueClaimKey(null);
      tasks.saveAndFlush(task);
      ran.countDown();
      return null;
    }).when(execution).executeQueuedTask(anyLong(), anyString(), any());
    try (var held = control.tryAcquire(9999L, 1L)) {
      assertThat(held).isNotNull();
      queue.dispatchPendingTasks();
      assertThat(ran.await(10, TimeUnit.SECONDS)).isTrue();
      assertThat(tasks.countByStatus("PENDING")).isEqualTo(128);
      assertThat(tasks.findById(eligible.getId()).orElseThrow().getStatus()).isEqualTo("SUCCESS");
    }
  }

  @Test void workerPoolRefusalRestoresTheOwnedTaskToPendingWithoutARejection() {
    SecurityTask task = tasks.saveAndFlush(pending(1));
    queue(1, 1);
    ((ThreadPoolExecutor) ReflectionTestUtils.getField(queue, "workers")).shutdown();
    queue.dispatchPendingTasks();
    SecurityTask waiting = tasks.findById(task.getId()).orElseThrow();
    assertThat(waiting.getStatus()).isEqualTo("PENDING");
    assertThat(waiting.getQueueClaimKey()).isNull();
    assertThat(waiting.getStartedAt()).isNull();
    assertThat(waiting.getErrorMessage()).isNull();
    assertThat(control.availableConcurrentSlots()).isEqualTo(1);
    assertThat(control.hasActiveWorker(task.getId())).isFalse();
  }

  @Test void claimsAndRestoresCannotOverwriteAnotherClaimOrCancellation() throws Exception {
    SecurityTask task = tasks.saveAndFlush(pending(1));
    String first = UUID.randomUUID().toString();
    String other = UUID.randomUUID().toString();
    assertThat(tasks.claimPendingTask(task.getId(), first, Instant.now())).isEqualTo(1);
    assertThat(tasks.claimPendingTask(task.getId(), other, Instant.now())).isZero();
    assertThat(tasks.requeueUnstartedClaim(task.getId(), other, "等待", Instant.now())).isZero();
    SecurityTask claimed = tasks.findById(task.getId()).orElseThrow();
    assertThat(new ObjectMapper().findAndRegisterModules().writeValueAsString(claimed))
        .doesNotContain("queueClaimKey", first);
    claimed.setStatus("CANCELLED");
    tasks.saveAndFlush(claimed);
    assertThat(tasks.requeueUnstartedClaim(task.getId(), first, "等待", Instant.now())).isZero();
    assertThat(tasks.findById(task.getId()).orElseThrow().getStatus()).isEqualTo("CANCELLED");
  }
}
