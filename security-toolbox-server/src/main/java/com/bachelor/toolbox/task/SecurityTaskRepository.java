package com.bachelor.toolbox.task;

import java.util.Collection;
import java.time.Instant;
import java.util.List;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

public interface SecurityTaskRepository extends JpaRepository<SecurityTask, Long> {
  java.util.Optional<SecurityTask> findByRetryRequestKey(String retryRequestKey);

  interface DispatchCandidate {
    Long getId();
    Long getTargetId();
  }

  @Query("""
      select task.id as id, task.targetId as targetId from SecurityTask task
      where task.status = 'PENDING' and task.id > :afterId order by task.id asc
      """)
  List<DispatchCandidate> findDispatchCandidates(@Param("afterId") long afterId, Pageable pageable);

  @Modifying(clearAutomatically = true, flushAutomatically = true)
  @Transactional
  @Query("""
      update SecurityTask task set task.status = 'RUNNING', task.queueClaimKey = :claimKey,
        task.startedAt = :now, task.queueStartedAt = :now, task.progressUpdatedAt = :now,
        task.progressMessage = '正在准备执行', task.progress = 5
      where task.id = :id and task.status = 'PENDING'
        and (task.workflowRunId is null or exists
          (select run.id from WorkflowRun run
           where run.id = task.workflowRunId and run.status = 'RUNNING'))
      """)
  int claimPendingTask(@Param("id") Long id, @Param("claimKey") String claimKey, @Param("now") Instant now);

  @Modifying(clearAutomatically = true, flushAutomatically = true)
  @Transactional
  @Query("""
      update SecurityTask task set task.status = 'PENDING', task.queueClaimKey = null,
        task.startedAt = null, task.queueStartedAt = null, task.progressUpdatedAt = :now,
        task.progressMessage = :message, task.progress = 0
      where task.id = :id and task.status = 'RUNNING' and task.queueClaimKey = :claimKey
        and task.progress = 5
      """)
  int requeueUnstartedClaim(@Param("id") Long id, @Param("claimKey") String claimKey,
      @Param("message") String message, @Param("now") Instant now);

  @Modifying(clearAutomatically = true, flushAutomatically = true)
  @Transactional
  @Query("""
      update SecurityTask task set task.status = 'PENDING',
        task.progressMessage = :message, task.progressUpdatedAt = :now
      where task.id = :id and task.status = 'BLOCKED'
        and (task.workflowRunId is null or exists
          (select run.id from WorkflowRun run
           where run.id = task.workflowRunId and run.status = 'RUNNING'))
      """)
  int activateBlockedWorkflowTask(
      @Param("id") Long id, @Param("message") String message, @Param("now") Instant now);

  /**
   * Put a skipped successor back into the dependency queue without reviving its finished marker.
   *
   * <p>Guarded on the exact current state so a concurrent retry, cancel or completion can never
   * be overwritten by a stale snapshot; callers must treat 0 rows as "someone changed it".
   */
  @Modifying(clearAutomatically = true, flushAutomatically = true)
  @Transactional
  @Query("""
      update SecurityTask task set task.status = 'BLOCKED',
        task.terminationReason = null, task.finishedAt = null,
        task.errorMessage = null, task.progress = 0,
        task.progressMessage = :message, task.progressUpdatedAt = :now
      where task.id = :id and task.status = 'SKIPPED'
        and task.terminationReason = :reason
        and (task.workflowRunId is null or exists
          (select run.id from WorkflowRun run
           where run.id = task.workflowRunId and run.status = 'RUNNING'))
      """)
  int requeueSkippedWorkflowTask(
      @Param("id") Long id,
      @Param("reason") String reason,
      @Param("message") String message,
      @Param("now") Instant now);

  /** Every successor that an earlier failed dependency turned into SKIPPED. */
  List<SecurityTask> findAllByWorkflowRunIdAndStatusAndTerminationReason(
      Long workflowRunId, String status, String terminationReason);

  List<SecurityTask> findAllByOrderByCreatedAtDesc();

  List<SecurityTask> findAllByProjectIdInOrderByCreatedAtDesc(Collection<Long> projectIds);

  List<SecurityTask> findAllByProjectIdIn(Collection<Long> projectIds, Pageable pageable);

  List<SecurityTask> findAllByTargetIdOrderByCreatedAtAsc(Long targetId);

  List<SecurityTask> findAllByTargetIdOrderByCreatedAtAsc(Long targetId, Pageable pageable);

  List<SecurityTask> findAllByProjectIdOrderByCreatedAtAsc(Long projectId);

  List<SecurityTask> findAllByProjectId(Long projectId, Pageable pageable);

  List<SecurityTask> findAllByWorkflowRunIdOrderByCreatedAtAsc(Long workflowRunId);

  List<SecurityTask> findAllByStatusOrderByCreatedAtAsc(String status);

  long countByStatus(String status);

  long countByStatusIn(Collection<String> statuses);

  long countByProjectIdIn(Collection<Long> projectIds);

  long countByProjectIdInAndStatusIn(Collection<Long> projectIds, Collection<String> statuses);

  boolean existsByTargetIdAndStatusIn(Long targetId, List<String> statuses);

  long countByTargetIdAndStatusIn(Long targetId, List<String> statuses);

  long countByProjectIdAndStatusIn(Long projectId, List<String> statuses);
}
