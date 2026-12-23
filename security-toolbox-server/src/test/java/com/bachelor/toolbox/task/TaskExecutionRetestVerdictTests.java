package com.bachelor.toolbox.task;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.bachelor.toolbox.audit.AuditService;
import com.bachelor.toolbox.finding.Finding;
import com.bachelor.toolbox.finding.FindingRepository;
import com.bachelor.toolbox.project.AssessmentProjectService;
import com.bachelor.toolbox.project.ProjectAuthorizationService;
import com.bachelor.toolbox.target.AuthorizedTarget;
import com.bachelor.toolbox.target.TargetService;
import com.bachelor.toolbox.tool.FindingDraft;
import com.bachelor.toolbox.tool.SecurityTool;
import com.bachelor.toolbox.tool.SecurityToolRegistry;
import com.bachelor.toolbox.tool.ToolExecutionObserver;
import com.bachelor.toolbox.tool.ToolExecutionResult;
import com.bachelor.toolbox.tool.ToolExecutionTimeoutException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeoutException;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Service-level tests through the public synchronous worker entry, not private-method invocation.
 * Tools, repositories, authorization checks and event delivery are simulated; execution control,
 * JSON serialization and the TaskExecutionService implementation are real. No scanner, database,
 * HTTP endpoint, desktop UI or durable queue is exercised, so these are not end-to-end tests.
 */
class TaskExecutionRetestVerdictTests {
  private static final long BASELINE_ID = 99L;
  private static final long SOURCE_TASK_ID = 40L;
  private static final String TOOL_CODE = "nuclei_scan";
  private static final String RULE_CODE = "NUCLEI_SCAN";
  private static final String VULNERABILITY_CODE = "CVE-TEST-001";
  private static final String SECURITY_KEY = "example.test:443/path";

  @Test
  void firstSuccessfulMissIncrementsCountWithoutConfirmingFix() throws Exception {
    Fixture fixture = new Fixture();
    fixture.toolReturns(List.of());

    SecurityTask task = fixture.execute(42L, "first-successful-miss");

    fixture.assertSuccessful(task);
    assertPending(fixture.baseline, 1);
    assertThat(fixture.baselineWrites).hasSize(1);
    assertThat(fixture.observationsFor(42L)).isEmpty();
    fixture.assertVerdict(task, false, 1);
    verify(fixture.projects).validateProjectTarget(1L, 7L);
    verify(fixture.targets).getCurrentlyAuthorized(7L);
    verify(fixture.snapshots).assertCurrentMatches(task, fixture.target, fixture.tool);
    verify(fixture.tool)
        .execute(eq(fixture.target), eq(Map.of()), any(ToolExecutionObserver.class));
  }

  @Test
  void secondSuccessfulMissConfirmsFixWithItsOwnTimeAndTaskId() throws Exception {
    Fixture fixture = new Fixture();
    fixture.toolReturns(List.of());
    SecurityTask first = fixture.execute(42L, "two-misses-first-pass");
    fixture.assertSuccessful(first);
    assertPending(fixture.baseline, 1);

    SecurityTask second = fixture.execute(43L, "two-misses-second-pass");

    fixture.assertSuccessful(second);
    assertConfirmed(fixture.baseline, 2, second);
    assertThat(fixture.baselineWrites).hasSize(2);
    assertThat(fixture.baselineWrites.get(0).verified()).isFalse();
    assertThat(fixture.baselineWrites.get(0).verifiedTaskId()).isNull();
    fixture.assertVerdict(second, false, 2);
  }

  @Test
  void fixedFindingReoccursAndRetainsHistoricalVerifiedTaskId() throws Exception {
    Fixture fixture = new Fixture();
    fixture.toolReturns(List.of());
    SecurityTask first = fixture.execute(42L, "fixed-recurrence-first-pass");
    fixture.assertSuccessful(first);
    SecurityTask confirming = fixture.execute(43L, "fixed-recurrence-confirming-pass");
    fixture.assertSuccessful(confirming);
    assertConfirmed(fixture.baseline, 2, confirming);
    fixture.toolReturns(List.of(matchingObservation()));

    SecurityTask reoccurrence =
        fixture.execute(44L, "fixed-hit-retains-historical-verified-task-id");

    fixture.assertSuccessful(reoccurrence);
    assertThat(fixture.baseline.getRetestCount()).isZero();
    assertThat(fixture.baseline.getStatus()).isEqualTo("REOPENED");
    assertThat(fixture.baseline.isVerified()).isFalse();
    assertThat(fixture.baseline.getVerifiedAt()).isNull();
    // The hit branch clears verified/verifiedAt, but does not clear verifiedTaskId.
    // This is the existing production behavior, not an expectation that the field be null.
    assertThat(fixture.baseline.getVerifiedTaskId()).isEqualTo(confirming.getId());
    assertThat(fixture.baselineWrites).hasSize(3);
    assertThat(fixture.observationsFor(44L)).singleElement().satisfies(found -> {
      assertThat(found.getTaskId()).isEqualTo(44L);
      assertThat(found.getTargetId()).isEqualTo(7L);
      assertThat(found.getSourceTool()).isEqualTo(TOOL_CODE);
      assertThat(found.getRuleCode()).isEqualTo(RULE_CODE);
      assertThat(found.getSecurityKey()).isEqualTo(SECURITY_KEY);
    });
    fixture.assertVerdict(reoccurrence, true, 0);
  }

  @Test
  void openFindingReoccursAndStaysOpenWhileResettingCount() throws Exception {
    Fixture fixture = new Fixture();
    fixture.toolReturns(List.of());
    SecurityTask first = fixture.execute(42L, "open-recurrence-first-pass");
    fixture.assertSuccessful(first);
    assertPending(fixture.baseline, 1);
    fixture.toolReturns(List.of(matchingObservation()));

    SecurityTask reoccurrence = fixture.execute(43L, "open-hit-stays-open");

    fixture.assertSuccessful(reoccurrence);
    assertPending(fixture.baseline, 0);
    // The audit result says REOPENED for any hit, even when the baseline remains OPEN.
    fixture.assertVerdict(reoccurrence, true, 0);
  }

  @Test
  void successfulHitBreaksThePassStreakAndTwoNewMissesAreRequired() throws Exception {
    Fixture fixture = new Fixture();
    fixture.toolReturns(List.of());
    SecurityTask first = fixture.execute(42L, "streak-first-miss");
    fixture.assertSuccessful(first);
    assertPending(fixture.baseline, 1);
    fixture.toolReturns(List.of(matchingObservation()));
    SecurityTask hit = fixture.execute(43L, "streak-breaking-hit");
    fixture.assertSuccessful(hit);
    assertPending(fixture.baseline, 0);
    fixture.toolReturns(List.of());
    SecurityTask newFirst = fixture.execute(44L, "streak-new-first-miss");
    fixture.assertSuccessful(newFirst);
    assertPending(fixture.baseline, 1);

    SecurityTask newSecond = fixture.execute(45L, "streak-new-second-miss");

    fixture.assertSuccessful(newSecond);
    assertConfirmed(fixture.baseline, 2, newSecond);
    assertThat(fixture.baselineWrites.stream().map(BaselineState::retestCount).toList())
        .containsExactly(1, 0, 1, 2);
  }

  @ParameterizedTest(name = "unsuccessful retest: {0}")
  @ValueSource(strings = {"TIMEOUT", "FAILED", "PARTIAL_TIMEOUT_EMPTY", "PARTIAL_TIMEOUT_HIT"})
  void unsuccessfulRetestPreservesCountAndNextSuccessCompletesSecondEffectivePass(
      String failureKind) throws Exception {
    Fixture fixture = new Fixture();
    fixture.toolReturns(List.of());
    SecurityTask first = fixture.execute(42L, failureKind + "-initial-successful-miss");
    fixture.assertSuccessful(first);
    assertPending(fixture.baseline, 1);
    BaselineState before = BaselineState.read(fixture.baseline);
    switch (failureKind) {
      case "TIMEOUT" -> fixture.toolThrows(new TimeoutException("simulated tool timeout"));
      case "FAILED" -> fixture.toolThrows(new IllegalStateException("simulated tool failure"));
      case "PARTIAL_TIMEOUT_EMPTY" -> fixture.toolThrows(new ToolExecutionTimeoutException(
          "simulated tool timeout", partialResult(List.of())));
      case "PARTIAL_TIMEOUT_HIT" -> fixture.toolThrows(new ToolExecutionTimeoutException(
          "simulated tool timeout", partialResult(List.of(matchingObservation()))));
      default -> throw new IllegalArgumentException("Unknown fixture outcome: " + failureKind);
    }

    SecurityTask unsuccessful = fixture.execute(43L, failureKind + "-preserves-baseline");

    String expectedStatus = "FAILED".equals(failureKind) ? "FAILED" : "TIMEOUT";
    assertThat(unsuccessful.getStatus()).isEqualTo(expectedStatus);
    assertThat(unsuccessful.getTerminationReason()).isEqualTo(expectedStatus);
    assertThat(unsuccessful.getFinishedAt()).isNotNull();
    assertThat(fixture.savedStatuses.get(43L)).contains(expectedStatus).doesNotContain("SUCCESS");
    assertThat(BaselineState.read(fixture.baseline)).isEqualTo(before);
    assertThat(fixture.baselineWrites).hasSize(1);
    verify(fixture.findings, times(1)).findById(BASELINE_ID);
    verify(fixture.findings, times(1)).save(fixture.baseline);
    verify(fixture.findings, never()).findAllByTaskIdOrderByCreatedAtAsc(43L);
    if (failureKind.startsWith("PARTIAL_TIMEOUT")) {
      assertThat(unsuccessful.getResultJson()).isNotNull();
      JsonNode saved = fixture.mapper.readTree(unsuccessful.getResultJson());
      assertThat(saved.path("data").path("partial").asBoolean()).isTrue();
      assertThat(saved.path("data").path("scanCompleted").asBoolean()).isFalse();
      assertThat(fixture.observationsFor(43L))
          .hasSize("PARTIAL_TIMEOUT_HIT".equals(failureKind) ? 1 : 0);
    } else {
      assertThat(unsuccessful.getResultJson()).isNull();
      assertThat(fixture.observationsFor(43L)).isEmpty();
    }
    fixture.toolReturns(List.of());

    SecurityTask nextSuccess = fixture.execute(44L, failureKind + "-next-successful-miss");

    fixture.assertSuccessful(nextSuccess);
    assertConfirmed(fixture.baseline, 2, nextSuccess);
    assertThat(fixture.baselineWrites).hasSize(2);
    fixture.assertVerdict(nextSuccess, false, 2);
  }

  @ParameterizedTest(name = "cancelled tool throws partial timeout: {0}")
  @ValueSource(booleans = {false, true})
  void cancellationPreservesCountDiscardsOutputAndAllowsNextSuccessfulPass(boolean throwsTimeout)
      throws Exception {
    Fixture fixture = new Fixture();
    fixture.toolReturns(List.of());
    SecurityTask first = fixture.execute(42L, "cancel-" + throwsTimeout + "-initial-miss");
    fixture.assertSuccessful(first);
    assertPending(fixture.baseline, 1);
    BaselineState before = BaselineState.read(fixture.baseline);
    doAnswer(invocation -> {
      fixture.control.requestCancellation(43L);
      if (throwsTimeout) {
        throw new ToolExecutionTimeoutException(
            "simulated timeout after cancellation", partialResult(List.of(matchingObservation())));
      }
      return successfulResult(List.of(matchingObservation()));
    }).when(fixture.tool)
        .execute(any(AuthorizedTarget.class), anyMap(), any(ToolExecutionObserver.class));

    SecurityTask cancelled = fixture.execute(43L, "cancel-" + throwsTimeout + "-preserves-baseline");

    assertThat(cancelled.getStatus()).isEqualTo("CANCELLED");
    assertThat(cancelled.getTerminationReason()).isEqualTo("CANCELLED");
    assertThat(cancelled.getTimeoutAt()).isNull();
    assertThat(cancelled.getFinishedAt()).isNotNull();
    assertThat(cancelled.getResultJson()).isNull();
    assertThat(fixture.savedStatuses.get(43L))
        .contains("CANCELLED").doesNotContain("SUCCESS", "TIMEOUT", "FAILED");
    assertThat(BaselineState.read(fixture.baseline)).isEqualTo(before);
    assertThat(fixture.baselineWrites).hasSize(1);
    assertThat(fixture.observationsFor(43L)).isEmpty();
    verify(fixture.findings, times(1)).findById(BASELINE_ID);
    verify(fixture.findings, times(1)).save(fixture.baseline);
    verify(fixture.findings, never()).findAllByTaskIdOrderByCreatedAtAsc(43L);
    assertThat(fixture.control.isCancellationRequested(43L)).isFalse();
    assertThat(Thread.currentThread().isInterrupted()).isFalse();
    fixture.toolReturns(List.of());

    SecurityTask nextSuccess = fixture.execute(44L, "cancel-" + throwsTimeout + "-next-successful-miss");

    fixture.assertSuccessful(nextSuccess);
    assertConfirmed(fixture.baseline, 2, nextSuccess);
    assertThat(fixture.baselineWrites).hasSize(2);
  }

  @ParameterizedTest(name = "vulnerability identity: {0}")
  @MethodSource("vulnerabilityIdentityCases")
  void successfulVerdictMatchesPersistedFindingsUsingCurrentIdentityRules(
      String caseName, String baselineTool, String baselineRule, String baselineKey,
      String baselineCode, String foundKey, String foundCode, boolean expectedReoccurrence)
      throws Exception {
    Fixture fixture = new Fixture();
    fixture.baseline.setSourceTool(baselineTool);
    fixture.baseline.setRuleCode(baselineRule);
    fixture.baseline.setSecurityKey(baselineKey);
    fixture.baseline.setVulnerabilityCode(baselineCode);
    fixture.toolReturns(List.of(observation(foundCode, foundKey)));

    SecurityTask task = fixture.execute(42L, "identity-" + caseName);

    fixture.assertSuccessful(task);
    assertPending(fixture.baseline, expectedReoccurrence ? 0 : 1);
    assertThat(fixture.baselineWrites).hasSize(1);
    assertThat(fixture.observationsFor(42L)).singleElement().satisfies(found -> {
      assertThat(found.getSourceTool()).isEqualTo(TOOL_CODE);
      assertThat(found.getRuleCode()).isEqualTo(RULE_CODE);
      assertThat(found.getVulnerabilityCode()).isEqualTo(foundCode);
      assertThat(found.getSecurityKey()).isEqualTo(foundKey);
    });
    fixture.assertVerdict(task, expectedReoccurrence, expectedReoccurrence ? 0 : 1);
  }

  private static Stream<Arguments> vulnerabilityIdentityCases() {
    return Stream.of(
        Arguments.of("stable-key-overrides-different-code", TOOL_CODE, RULE_CODE,
            SECURITY_KEY, VULNERABILITY_CODE, SECURITY_KEY, "CVE-TEST-OTHER", true),
        Arguments.of("different-stable-key-does-not-fall-back", TOOL_CODE, RULE_CODE,
            SECURITY_KEY, VULNERABILITY_CODE, "example.test:443/other", VULNERABILITY_CODE, false),
        Arguments.of("different-source-tool-is-not-match", "other_tool", RULE_CODE,
            SECURITY_KEY, VULNERABILITY_CODE, SECURITY_KEY, VULNERABILITY_CODE, false),
        Arguments.of("different-rule-is-not-match", TOOL_CODE, "OTHER_RULE",
            SECURITY_KEY, VULNERABILITY_CODE, SECURITY_KEY, VULNERABILITY_CODE, false),
        Arguments.of("null-key-falls-back-to-code", TOOL_CODE, RULE_CODE,
            null, VULNERABILITY_CODE, "example.test:443/other", VULNERABILITY_CODE, true),
        Arguments.of("blank-key-falls-back-to-code", TOOL_CODE, RULE_CODE,
            "   ", VULNERABILITY_CODE, SECURITY_KEY, VULNERABILITY_CODE, true),
        Arguments.of("blank-key-with-different-code-is-not-match", TOOL_CODE, RULE_CODE,
            "   ", VULNERABILITY_CODE, SECURITY_KEY, "CVE-TEST-OTHER", false));
  }

  private static void assertPending(Finding baseline, int expectedCount) {
    assertThat(baseline.getStatus()).isEqualTo("OPEN");
    assertThat(baseline.getRetestCount()).isEqualTo(expectedCount);
    assertThat(baseline.isVerified()).isFalse();
    assertThat(baseline.getVerifiedAt()).isNull();
    assertThat(baseline.getVerifiedTaskId()).isNull();
  }

  private static void assertConfirmed(Finding baseline, int expectedCount, SecurityTask task) {
    assertThat(baseline.getStatus()).isEqualTo("FIXED");
    assertThat(baseline.getRetestCount()).isEqualTo(expectedCount);
    assertThat(baseline.isVerified()).isTrue();
    assertThat(baseline.getVerifiedTaskId()).isEqualTo(task.getId());
    assertThat(baseline.getVerifiedAt()).isNotNull()
        .isAfterOrEqualTo(task.getStartedAt()).isBeforeOrEqualTo(task.getFinishedAt());
  }

  private static FindingDraft matchingObservation() {
    return observation(VULNERABILITY_CODE, SECURITY_KEY);
  }

  private static FindingDraft observation(String vulnerabilityCode, String securityKey) {
    return new FindingDraft(
        "Simulated template match", "HIGH", "Simulated tool output", "simulated-template-hit",
        "Manually inspect the entry", vulnerabilityCode, securityKey);
  }

  private static ToolExecutionResult successfulResult(List<FindingDraft> findings) {
    return new ToolExecutionResult(
        "Simulated successful tool output", Map.of("fixture", true, "scanCompleted", true), findings);
  }

  private static ToolExecutionResult partialResult(List<FindingDraft> findings) {
    return new ToolExecutionResult(
        "Simulated incomplete tool output",
        Map.of("fixture", true, "partial", true, "scanCompleted", false,
            "terminationReason", "TIMEOUT"), findings);
  }

  private record BaselineState(
      String status, int retestCount, boolean verified, Instant verifiedAt, Long verifiedTaskId) {
    static BaselineState read(Finding finding) {
      return new BaselineState(finding.getStatus(), finding.getRetestCount(), finding.isVerified(),
          finding.getVerifiedAt(), finding.getVerifiedTaskId());
    }
  }

  private static final class Fixture {
    final SecurityTaskRepository tasks = mock(SecurityTaskRepository.class);
    final FindingRepository findings = mock(FindingRepository.class);
    final TargetService targets = mock(TargetService.class);
    final AssessmentProjectService projects = mock(AssessmentProjectService.class);
    final SecurityToolRegistry registry = mock(SecurityToolRegistry.class);
    final AuditService audit = mock(AuditService.class);
    final TaskSnapshotService snapshots = mock(TaskSnapshotService.class);
    final TaskProgressEventService progress = mock(TaskProgressEventService.class);
    final ProjectAuthorizationService authorization = mock(ProjectAuthorizationService.class);
    final TaskExecutionControlService control = new TaskExecutionControlService(1, 1);
    final ObjectMapper mapper = new ObjectMapper();
    final AuthorizedTarget target = new AuthorizedTarget();
    final SecurityTool tool = mock(SecurityTool.class);
    final Finding baseline = new Finding();
    final Map<Long, SecurityTask> taskRows = new LinkedHashMap<>();
    final Map<Long, List<String>> savedStatuses = new LinkedHashMap<>();
    final List<Finding> persistedObservations = new ArrayList<>();
    final List<BaselineState> baselineWrites = new ArrayList<>();
    final TaskExecutionService service;

    Fixture() throws Exception {
      baseline.setId(BASELINE_ID);
      baseline.setTaskId(SOURCE_TASK_ID);
      baseline.setTargetId(7L);
      baseline.setTitle("Simulated baseline finding");
      baseline.setSeverity("HIGH");
      baseline.setSourceTool(TOOL_CODE);
      baseline.setRuleCode(RULE_CODE);
      baseline.setVulnerabilityCode(VULNERABILITY_CODE);
      baseline.setSecurityKey(SECURITY_KEY);
      target.setId(7L);
      target.setTargetValue("https://example.test");
      when(authorization.callWithSystemAccess(any(Callable.class)))
          .thenAnswer(invocation -> ((Callable<?>) invocation.getArgument(0)).call());
      when(tasks.findById(anyLong()))
          .thenAnswer(invocation -> Optional.ofNullable(taskRows.get((Long) invocation.getArgument(0))));
      when(tasks.save(any(SecurityTask.class))).thenAnswer(invocation -> {
        SecurityTask saved = invocation.getArgument(0);
        savedStatuses.computeIfAbsent(saved.getId(), ignored -> new ArrayList<>()).add(saved.getStatus());
        return saved;
      });
      when(targets.getCurrentlyAuthorized(7L)).thenReturn(target);
      when(registry.require(TOOL_CODE)).thenReturn(tool);
      when(tool.code()).thenReturn(TOOL_CODE);
      when(findings.findById(BASELINE_ID)).thenReturn(Optional.of(baseline));
      // Queries return only observations actually passed through saveFindings for that task.
      // This is a stateful repository substitute, not real database persistence.
      when(findings.save(any(Finding.class))).thenAnswer(invocation -> {
        Finding saved = invocation.getArgument(0);
        if (saved == baseline) {
          baselineWrites.add(BaselineState.read(saved));
        } else {
          persistedObservations.add(saved);
        }
        return saved;
      });
      when(findings.findAllByTaskIdOrderByCreatedAtAsc(anyLong()))
          .thenAnswer(invocation -> observationsFor((Long) invocation.getArgument(0)));
      service = new TaskExecutionService(tasks, findings, targets, projects, registry, audit, mapper,
          snapshots, control, progress, authorization);
    }

    void toolReturns(List<FindingDraft> observations) throws Exception {
      // doReturn permits replacing a preceding timeout/failure/cancellation answer safely.
      doReturn(successfulResult(observations)).when(tool)
          .execute(any(AuthorizedTarget.class), anyMap(), any(ToolExecutionObserver.class));
    }

    void toolThrows(Exception exception) throws Exception {
      doThrow(exception).when(tool)
          .execute(any(AuthorizedTarget.class), anyMap(), any(ToolExecutionObserver.class));
    }

    SecurityTask execute(long taskId, String caseName) {
      // Each invocation gets a new PENDING row with explicit retest provenance; task creation
      // services, a durable queue claim and authorization persistence are outside this fixture.
      SecurityTask task = new SecurityTask();
      task.setId(taskId);
      task.setTargetId(7L);
      task.setProjectId(1L);
      task.setToolCode(TOOL_CODE);
      task.setRuleCode(RULE_CODE);
      task.setVulnerabilityCode(VULNERABILITY_CODE);
      task.setSourceTaskId(SOURCE_TASK_ID);
      task.setSourceFindingId(BASELINE_ID);
      task.setStatus("PENDING");
      task.setRequestJson("{}");
      task.setAuthorizationSnapshotHash("authorization-hash");
      taskRows.put(taskId, task);
      try {
        service.executeNow(taskId);
      } finally {
        // Print getter values before assertions, including when execution itself throws.
        // These are observations of simulated-dependency service execution, not expected values.
        System.out.printf(
            "THESIS_RETEST_OBSERVATION case=%s dependencyMode=MOCK_TOOL_REPOSITORIES "
                + "taskId=%s taskStatus=%s baselineStatus=%s retestCount=%d verified=%s "
                + "verifiedAt=%s verifiedTaskId=%s baselineSaveCalls=%d observedAt=%s%n",
            caseName, task.getId(), task.getStatus(), baseline.getStatus(), baseline.getRetestCount(),
            baseline.isVerified(), baseline.getVerifiedAt(), baseline.getVerifiedTaskId(),
            baselineWrites.size(), Instant.now());
      }
      return task;
    }

    List<Finding> observationsFor(long taskId) {
      return persistedObservations.stream()
          .filter(found -> Long.valueOf(taskId).equals(found.getTaskId())).toList();
    }

    void assertSuccessful(SecurityTask task) {
      assertThat(task.getStatus()).isEqualTo("SUCCESS");
      assertThat(task.getProgress()).isEqualTo(100);
      assertThat(task.getFinishedAt()).isNotNull();
      assertThat(task.getResultJson()).isNotNull();
      assertThat(savedStatuses.get(task.getId())).contains("SUCCESS")
          .doesNotContain("FAILED", "TIMEOUT", "CANCELLED");
      verify(audit).record("EXECUTE_TOOL", "TASK", task.getId(), TOOL_CODE, "SUCCESS", task.getId(),
          "authorization-hash");
    }

    void assertVerdict(SecurityTask task, boolean reoccurred, int passes) {
      // Current audit labels are PENDING for a miss (even at FIXED) and REOPENED for any hit.
      verify(audit).record("RETEST_VERDICT", "FINDING", BASELINE_ID,
          "retestTaskId=" + task.getId() + "; reoccurred=" + reoccurred + "; passes=" + passes,
          reoccurred ? "REOPENED" : "PENDING");
    }
  }
}
