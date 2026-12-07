package com.bachelor.toolbox.task;

import jakarta.persistence.*;
import java.time.Instant;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(name = "security_tasks", indexes = @Index(name = "idx_security_tasks_status_id", columnList = "status,id"))
public class SecurityTask {
  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(nullable = false)
  private Long targetId;

  @Column(nullable = false)
  private Long projectId;

  @Column(nullable = false, length = 50)
  private String toolCode;

  @Column(length = 64)
  private String ruleCode;

  @Column(length = 64)
  private String vulnerabilityCode;

  @Column(length = 71)
  private String workflowDigest;

  private Long workflowRunId;

  @Column(length = 80)
  private String workflowNodeId;

  @Column(length = 160)
  private String nodeRunId;

  private Integer workflowGroup;

  @Column(columnDefinition = "TEXT")
  private String dependencyTaskIds;

  /** Graph prerequisites requiring success; null preserves legacy all-success dependencies. */
  @Column(columnDefinition = "TEXT")
  private String successDependencyTaskIds;

  @Column(length = 16)
  private String effectiveRisk;

  private Boolean workflowApprovalRequired;

  @Column(nullable = false, length = 30)
  private String status;

  @Column(nullable = false)
  private int progress;

  /**
   * Nullable for backward compatibility with databases created before live progress metadata
   * existed.
   */
  private Boolean progressDeterminate;

  private Long progressCompleted;
  private Long progressTotal;

  @Column(length = 500)
  private String progressMessage;

  private Instant progressUpdatedAt;

  @Column(columnDefinition = "TEXT")
  private String requestJson;

  @Column(columnDefinition = "TEXT")
  private String resultJson;

  @Column(columnDefinition = "TEXT")
  private String executionLog;

  @Column(columnDefinition = "TEXT")
  private String targetSnapshotJson;

  @Column(length = 200)
  private String allowedPortsSnapshot;

  @Column(columnDefinition = "TEXT")
  private String authorizationStatementSnapshot;
  private Instant authorizationValidFromSnapshot;
  private Instant authorizationExpiresAtSnapshot;

  @Column(length = 500)
  private String toolVersionSnapshot;

  @Column(length = 64)
  private String ruleVersionSnapshot;

  @Column(length = 64)
  private String nucleiTemplateHashSnapshot;

  private Instant snapshotCapturedAt;

  @Column(length = 16)
  private String snapshotSchemaVersion;

  @Column(length = 64)
  private String authorizationSnapshotHash;

  private Long sourceTaskId;

  /** Nullable for existing tasks and manual callers that do not request idempotency. */
  @com.fasterxml.jackson.annotation.JsonIgnore
  @Column(length = 64, unique = true, updatable = false)
  private String retryRequestKey;

  /** Finding that explicitly initiated this regression task, if any. */
  private Long sourceFindingId;

  /** Internal ownership token for an atomic queue claim; never part of the public task payload. */
  @com.fasterxml.jackson.annotation.JsonIgnore
  @Column(length = 36)
  private String queueClaimKey;

  @Column(length = 32)
  private String terminationReason;

  private Instant timeoutAt;
  private Instant queueEnteredAt;
  private Instant queueStartedAt;

  @Column(length = 2000)
  private String errorMessage;

  @Column(nullable = false, updatable = false)
  private Instant createdAt;

  private Instant startedAt;
  private Instant finishedAt;

  @PrePersist
  void prePersist() {
    createdAt = Instant.now();
  }
}
