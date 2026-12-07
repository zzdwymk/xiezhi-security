package com.bachelor.toolbox.task;

import jakarta.persistence.LockModeType;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface WorkflowRunRepository extends JpaRepository<WorkflowRun, Long> {
  List<WorkflowRun> findAllByProjectIdAndClearedAtIsNullOrderByCreatedAtDesc(
      Long projectId, Pageable pageable);

  /** Resolve terminal hints without loading large task request/result/log columns. */
  @Query("""
      select distinct task.workflowRunId from SecurityTask task
      where task.id in :taskIds and task.workflowRunId is not null
      order by task.workflowRunId
      """)
  List<Long> findRunIdsForTaskIds(@Param("taskIds") Collection<Long> taskIds);

  /** Periodic compensation for missed terminal hints and service restarts. */
  @Query("""
      select run.id from WorkflowRun run
      where run.clearedAt is null and run.status in ('RUNNING', 'STOPPING')
      order by run.id
      """)
  List<Long> findActiveRunIds();

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select run from WorkflowRun run where run.id = :id")
  Optional<WorkflowRun> findByIdForUpdate(@Param("id") Long id);
}
