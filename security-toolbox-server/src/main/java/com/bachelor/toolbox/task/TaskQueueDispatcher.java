package com.bachelor.toolbox.task;

import jakarta.annotation.PreDestroy;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

/**
 * The database is the waiting queue. Only tasks with both concurrency permits
 * are claimed and handed to workers; the shared Spring @Async pool is not used.
 */
@Service
public class TaskQueueDispatcher {
  private static final Logger log = LoggerFactory.getLogger(TaskQueueDispatcher.class);
  private static final int PAGE_SIZE = 128;
  private final SecurityTaskRepository tasks;
  private final TaskExecutionControlService control;
  private final TaskExecutionService execution;
  private final WorkflowTaskDependencyScheduler dependencies;
  private final WorkflowRunService workflowRuns;
  private long lastRunReconcileNanos;
  private final long intervalMs;
  private final boolean autoStart;
  private final ScheduledExecutorService dispatcher;
  private final ThreadPoolExecutor workers;
  private final Set<Long> inFlight = ConcurrentHashMap.newKeySet();
  private final AtomicBoolean wakeQueued = new AtomicBoolean();
  private volatile boolean ready;
  private volatile boolean closed;

  public TaskQueueDispatcher(
      SecurityTaskRepository tasks,
      TaskExecutionControlService control,
      TaskExecutionService execution,
      WorkflowTaskDependencyScheduler dependencies,
      WorkflowRunService workflowRuns,
      @Value("${toolbox.execution.dispatch-interval-ms:500}") long intervalMs,
      @Value("${toolbox.execution.dispatcher-auto-start:true}") boolean autoStart) {
    this.tasks = tasks;
    this.control = control;
    this.execution = execution;
    this.dependencies = dependencies;
    this.workflowRuns = workflowRuns;
    this.intervalMs = Math.max(100, intervalMs);
    // Integration tests that assert exact interactions disable the background
    // sweep; the periodic tick otherwise keeps dispatching leftover PENDING rows
    // and races their strict verifyNoInteractions() checks.
    this.autoStart = autoStart;
    this.dispatcher = Executors.newSingleThreadScheduledExecutor(threads("task-dispatch-"));
    // No second waiting queue: the database owns the backlog. Threads are
    // created only for tasks holding permits and never exceed the policy cap.
    this.workers = new ThreadPoolExecutor(
        0, TaskExecutionSetting.MAX_CONCURRENT_UPPER_BOUND, 60, TimeUnit.SECONDS,
        new SynchronousQueue<>(), threads("security-task-worker-"));
  }

  private static ThreadFactory threads(String prefix) {
    AtomicInteger sequence = new AtomicInteger();
    return runnable -> {
      Thread thread = new Thread(runnable, prefix + sequence.incrementAndGet());
      thread.setDaemon(true);
      return thread;
    };
  }

  @EventListener(ApplicationReadyEvent.class)
  @Order(Ordered.LOWEST_PRECEDENCE)
  public synchronized void start() {
    if (ready || closed) return;
    ready = true;
    if (!autoStart) return;
    dispatcher.scheduleWithFixedDelay(this::tick, 0, intervalMs, TimeUnit.MILLISECONDS);
  }

  @EventListener
  public void queued(TaskQueuedEvent ignored) {
    requestDispatch();
  }

  /** At most one wake-up is queued, even for a batch with thousands of tasks. */
  void requestDispatch() {
    if (!ready || closed || !wakeQueued.compareAndSet(false, true)) return;
    try {
      dispatcher.execute(() -> {
        try { tick(); }
        finally { wakeQueued.set(false); }
      });
    } catch (RejectedExecutionException stopping) {
      wakeQueued.set(false);
      // Shutdown never changes persisted PENDING tasks into failures.
    }
  }

  private void tick() {
    try { dispatchPendingTasks(); }
    catch (RuntimeException failure) {
      log.warn("任务调度暂不可用，已保存的任务将继续等待下次调度", failure);
    }
  }

  /** Keyset paging avoids loading snapshots/results or starving other targets. */
  synchronized void dispatchPendingTasks() {
    if (closed) return;
    try { dependencies.drainBlockedTasks(); }
    catch (RuntimeException failure) {
      log.warn("工作流依赖检查暂不可用，下次调度将继续检查", failure);
    }
    long nowNanos = System.nanoTime();
    boolean reconcileRuns = lastRunReconcileNanos == 0
        || nowNanos - lastRunReconcileNanos >= TimeUnit.SECONDS.toNanos(30);
    try {
      workflowRuns.refreshQueuedRuns(reconcileRuns);
      if (reconcileRuns) lastRunReconcileNanos = nowNanos;
    } catch (RuntimeException failure) {
      log.warn("工作流运行状态刷新暂不可用，下次调度将继续刷新", failure);
    }
    long afterId = 0;
    while (!closed && control.availableConcurrentSlots() > 0) {
      List<SecurityTaskRepository.DispatchCandidate> candidates =
          tasks.findDispatchCandidates(afterId, PageRequest.of(0, PAGE_SIZE));
      if (candidates.isEmpty()) return;
      for (SecurityTaskRepository.DispatchCandidate candidate : candidates) {
        afterId = candidate.getId();
        if (closed || control.availableConcurrentSlots() == 0) return;
        if (!inFlight.add(candidate.getId())) continue;
        TaskExecutionControlService.Permit permit =
            control.tryAcquire(candidate.getId(), candidate.getTargetId());
        if (permit == null) {
          inFlight.remove(candidate.getId());
          continue;
        }
        String claimKey = UUID.randomUUID().toString();
        boolean claimed = false;
        boolean submitted = false;
        try {
          // The conditional update also prevents duplicate execution by a
          // second dispatcher and cannot revive a cancelled/stopped task.
          claimed = tasks.claimPendingTask(candidate.getId(), claimKey, Instant.now()) == 1;
          if (!claimed) continue;
          workers.execute(() -> {
            try { execution.executeQueuedTask(candidate.getId(), claimKey, permit); }
            catch (RuntimeException failure) {
              log.warn("任务执行器异常，taskId={}", candidate.getId(), failure);
              try {
                // Recovery is guarded to our claim at the initial preparation
                // phase only; a tool that already started is never replayed.
                tasks.requeueUnstartedClaim(candidate.getId(), claimKey,
                    "等待本地执行资源", Instant.now());
              } catch (RuntimeException restoreFailure) {
                log.warn("恢复未启动任务排队状态失败，taskId={}", candidate.getId(), restoreFailure);
              }
            } finally {
              permit.close();
              inFlight.remove(candidate.getId());
              requestDispatch();
            }
          });
          submitted = true;
        } catch (RejectedExecutionException busy) {
          // A finishing thread may still be handing itself back to the pool.
          // Keep the task queued; do not publish a terminal rejection.
          if (claimed) tasks.requeueUnstartedClaim(
              candidate.getId(), claimKey, "等待本地执行资源", Instant.now());
          return;
        } catch (RuntimeException failure) {
          if (claimed) tasks.requeueUnstartedClaim(
              candidate.getId(), claimKey, "等待本地执行资源", Instant.now());
          throw failure;
        } finally {
          if (!submitted) {
            permit.close();
            inFlight.remove(candidate.getId());
          }
        }
      }
      if (candidates.size() < PAGE_SIZE) return;
    }
  }

  @PreDestroy
  public synchronized void shutdown() {
    closed = true;
    dispatcher.shutdownNow();
    workers.shutdownNow();
  }
}
