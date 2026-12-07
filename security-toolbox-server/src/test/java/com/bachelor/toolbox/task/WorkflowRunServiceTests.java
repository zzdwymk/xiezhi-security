package com.bachelor.toolbox.task;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.bachelor.toolbox.ai.AgentWorkflowSpecService;
import com.bachelor.toolbox.audit.AuditService;
import com.bachelor.toolbox.common.ApiException;
import com.bachelor.toolbox.dependency.DependencyDetectionService;
import com.bachelor.toolbox.dependency.SystemDependenciesResponse;
import com.bachelor.toolbox.dependency.SystemDependenciesResponse.DependencyStatus;
import com.bachelor.toolbox.project.AssessmentProjectService;
import com.bachelor.toolbox.target.AuthorizedTarget;
import com.bachelor.toolbox.target.TargetService;
import com.bachelor.toolbox.target.WebTargetResolver;
import com.bachelor.toolbox.tool.ScannerPocSelectionService;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.scheduling.annotation.Async;

class WorkflowRunServiceTests {
  private static final Long PROJECT_ID = 7L;
  private static final Long TARGET_ID = 9L;
  private static final String DIGEST = "sha256:" + "a".repeat(64);

  private final WorkflowRunRepository runs = mock(WorkflowRunRepository.class);
  private final SecurityTaskRepository tasks = mock(SecurityTaskRepository.class);
  private final TaskService taskService = mock(TaskService.class);
  private final AgentWorkflowSpecService workflowSpecs = mock(AgentWorkflowSpecService.class);
  private final AssessmentProjectService projects = mock(AssessmentProjectService.class);
  private final TargetService targets = mock(TargetService.class);
  private final DependencyDetectionService dependencies = mock(DependencyDetectionService.class);
  private final ScannerPocSelectionService scannerPocs = mock(ScannerPocSelectionService.class);
  private final AuditService audit = mock(AuditService.class);
  private final ObjectMapper objectMapper = new ObjectMapper().findAndRegisterModules();
  private final WorkflowRunStopTransactionService stopTransactions =
      mock(WorkflowRunStopTransactionService.class);
  private final WebTargetResolver webTargetResolver = mock(WebTargetResolver.class);
  private final List<SecurityTask> createdTasks = new ArrayList<>();
  private final List<CreateTaskRequest> createdRequests = new ArrayList<>();
  private final Map<String, List<Long>> createdDependencies = new LinkedHashMap<>();

  private WorkflowRunService service;

  @BeforeEach
  void setUp() throws Exception {
    service =
        new WorkflowRunService(
            runs,
            tasks,
            taskService,
            workflowSpecs,
            projects,
            targets,
            dependencies,
            scannerPocs,
            audit,
            objectMapper,
            stopTransactions,
            webTargetResolver,
            new com.bachelor.toolbox.target.PortRangeParser(),
            65535,
            65535);
    AuthorizedTarget target = new AuthorizedTarget();
    target.setId(TARGET_ID);
    target.setTargetValue("http://127.0.0.1:8000");
    target.setAllowedPorts("80,443,8000-8002");
    when(targets.getCurrentlyAuthorized(TARGET_ID, PROJECT_ID)).thenReturn(target);
    when(dependencies.detect()).thenReturn(availableDependencies());
    when(webTargetResolver.tryResolve(any()))
        .thenReturn(List.of(URI.create("http://127.0.0.1:8000")));
    when(runs.save(any(WorkflowRun.class)))
        .thenAnswer(
            invocation -> {
              WorkflowRun run = invocation.getArgument(0);
              if (run.getId() == null) run.setId(42L);
              return run;
            });
    when(tasks.findAllByWorkflowRunIdOrderByCreatedAtAsc(42L))
        .thenAnswer(invocation -> List.copyOf(createdTasks));
    when(runs.findRunIdsForTaskIds(any())).thenReturn(List.of(42L));
    when(taskService.createWorkflowTask(
            any(CreateTaskRequest.class),
            anyString(),
            anyString(),
            anyString(),
            anyInt(),
            anyString(),
            anyBoolean(),
            anyList(),
            eq(42L)))
        .thenAnswer(
            invocation -> {
              CreateTaskRequest request = invocation.getArgument(0);
              String nodeId = invocation.getArgument(2);
              List<Long> dependencyIds = invocation.getArgument(7);
              SecurityTask task = workflowTask(createdTasks.size() + 11L, nodeId, request.toolCode());
              task.setStatus(dependencyIds.isEmpty() ? "PENDING" : "BLOCKED");
              task.setWorkflowGroup(invocation.getArgument(4));
              createdTasks.add(task);
              createdRequests.add(request);
              createdDependencies.put(nodeId, List.copyOf(dependencyIds));
              return task;
            });
  }

  @Test
  void startsOnePersistedRunWithDependenciesAndTargetDefaults() throws Exception {
    List<Map<String, Object>> steps =
        List.of(
            step("scan", "nmap_service_scan", 0, false, List.of(), Map.of()),
            step("headers", "http_security_check", 1, false, List.of("scan"), Map.of()));
    stubSnapshot(steps);

    WorkflowRunDtos.Detail detail = service.start(startRequest(List.of(), List.of()));

    assertThat(detail.run().id()).isEqualTo(42L);
    assertThat(detail.run().status()).isEqualTo("RUNNING");
    assertThat(createdTasks).hasSize(2).allMatch(task -> task.getWorkflowRunId().equals(42L));
    assertThat(createdDependencies.get("scan")).isEmpty();
    assertThat(createdDependencies.get("headers")).containsExactly(11L);
    assertThat(createdRequests.get(0).parameters())
        .containsEntry("ports", "80,443,8000-8002")
        .containsEntry("mode", "quick");
    assertThat(createdRequests.get(1).parameters()).containsEntry("check", "cookies");
  }

  @Test
  void workflowCannotBypassCentralParameterWhitelistWithToolSpecificKey() {
    stubSnapshot(List.of(
        step("headers", "http_headers", 0, false, List.of(), Map.of("path", "/admin"))));

    WorkflowRunDtos.PreflightResponse preflight = service.preflight(
        new WorkflowRunDtos.SnapshotRequest(PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST));

    assertThat(preflight.issues()).singleElement().satisfies(issue -> {
      assertThat(issue.nodeId()).isEqualTo("headers");
      assertThat(issue.reason()).contains("http_headers").contains("path");
    });
    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .isInstanceOf(ApiException.class).hasMessageContaining("path");
    verify(runs, never()).save(any());
    assertThat(createdRequests).isEmpty();
  }

  @Test
  void workflowCannotInjectFrameworkInternalChannelKey() {
    stubSnapshot(List.of(
        step("headers", "http_headers", 0, false, List.of(),
            Map.of("__resolvedWebBases", List.of("http://169.254.169.254/")))));

    WorkflowRunDtos.PreflightResponse preflight = service.preflight(
        new WorkflowRunDtos.SnapshotRequest(PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST));

    assertThat(preflight.issues()).singleElement().satisfies(issue -> {
      assertThat(issue.nodeId()).isEqualTo("headers");
      assertThat(issue.reason()).contains("保留键");
    });
    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .isInstanceOf(ApiException.class).hasMessageContaining("保留键");
    verify(runs, never()).save(any());
    assertThat(createdRequests).isEmpty();
  }

  @Test
  void legacyTcpPortModeIsNormalizedBeforeCentralValidation() throws Exception {
    stubSnapshot(List.of(
        step("ports", "tcp_ports", 0, false, List.of(), Map.of("mode", "quick", "ports", "80"))));

    assertThat(service.preflight(
        new WorkflowRunDtos.SnapshotRequest(PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST))
        .issues()).isEmpty();
    service.start(startRequest(List.of(), List.of()));

    assertThat(createdRequests).singleElement().satisfies(request ->
        assertThat(request.parameters()).containsEntry("ports", "80").doesNotContainKey("mode"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"0", "65536", "eighty", "80<script>", "81"})
  void invalidTcpPortsAreReportedBeforeAnyWorkflowTaskCanBeCreated(String ports) {
    stubSnapshot(List.of(step("ports", "tcp_ports", 0, false, List.of(), Map.of("ports", ports))));

    WorkflowRunDtos.PreflightResponse result = service.preflight(
        new WorkflowRunDtos.SnapshotRequest(PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST));

    assertThat(result.issues()).singleElement().satisfies(issue -> {
      assertThat(issue.nodeId()).isEqualTo("ports");
      assertThat(issue.toolCode()).isEqualTo("tcp_ports");
      assertThat(issue.reason()).contains("端口");
    });
    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .isInstanceOf(ApiException.class).hasMessageContaining("端口");
    verify(runs, never()).save(any());
    assertThat(createdRequests).isEmpty();
  }

  @Test
  void validTcpPortPassesPreflightAndIsPreservedInTheCreatedTask() throws Exception {
    stubSnapshot(List.of(step("ports", "tcp_ports", 0, false, List.of(), Map.of("ports", "80"))));
    assertThat(service.preflight(new WorkflowRunDtos.SnapshotRequest(
        PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST)).issues()).isEmpty();
    service.start(startRequest(List.of(), List.of()));
    assertThat(createdRequests).singleElement()
        .satisfies(request -> assertThat(request.parameters()).containsEntry("ports", "80"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"0", "65536", "eighty", "80<script>", "81"})
  void nmapUsesTheSamePreflightPortValidation(String ports) {
    stubSnapshot(List.of(step("nmap", "nmap_service_scan", 0, false, List.of(), Map.of("ports", ports))));
    assertThat(service.preflight(new WorkflowRunDtos.SnapshotRequest(
        PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST)).issues()).singleElement()
        .satisfies(issue -> assertThat(issue.reason()).contains("端口"));
    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .isInstanceOf(ApiException.class).hasMessageContaining("端口");
    verify(runs, never()).save(any());
    assertThat(createdRequests).isEmpty();
  }

  @Test
  void retrievalCreatesAPersistedTaskAndRetainsItsSuccessDependency() throws Exception {
    stubSnapshot(List.of(
        step("context", "retrieve_project_context", 0, false, List.of(), Map.of("query", "响应头")),
        step("headers", "http_headers", 1, false, List.of("context"), Map.of())));
    WorkflowRunDtos.Detail result = service.start(startRequest(List.of(), List.of()));
    assertThat(result.tasks()).hasSize(2);
    assertThat(createdTasks.get(0).getToolCode()).isEqualTo("retrieve_project_context");
    assertThat(createdRequests.get(0).parameters()).containsExactlyEntriesOf(Map.of("query", "响应头"));
    assertThat(createdDependencies.get("headers")).containsExactly(createdTasks.get(0).getId());
    assertThat(createdTasks.get(1).getSuccessDependencyTaskIds()).isEqualTo("[11]");
  }

  @Test
  void retrievalOnlyWorkflowNoLongerCreatesZeroTasks() throws Exception {
    stubSnapshot(List.of(step("context", "retrieve_project_context", 0, false, List.of(), Map.of())));
    assertThat(service.start(startRequest(List.of(), List.of())).tasks()).hasSize(1);
    assertThat(createdRequests.get(0).parameters()).containsEntry("query",
        com.bachelor.toolbox.tool.ProjectContextRetrievalTool.DEFAULT_QUERY);
  }

  @Test
  void retrievalCannotOverrideItsProjectOrTargetThroughParameters() {
    stubSnapshot(List.of(step("context", "retrieve_project_context", 0, false, List.of(),
        Map.of("query", "证据", "projectId", 999))));
    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .isInstanceOf(ApiException.class).hasMessageContaining("不接受参数", "projectId");
    verify(runs, never()).save(any());
  }

  @Test
  void explicitlySkippedInvalidRetrievalStillHasAPersistedDependency() throws Exception {
    stubSnapshot(List.of(
        step("context", "retrieve_project_context", 0, false, List.of(), Map.of("query", 5)),
        step("headers", "http_headers", 1, false, List.of("context"), Map.of())));
    SecurityTask skipped = workflowTask(11L, "context", "retrieve_project_context");
    skipped.setStatus("SKIPPED");
    when(taskService.createSkippedWorkflowTask(any(), anyString(), eq("context"), anyString(),
        anyInt(), anyString(), anyBoolean(), anyList(), eq(42L), anyString()))
        .thenAnswer(invocation -> { createdTasks.add(skipped); return skipped; });
    service.start(startRequest(List.of(), List.of("context")));
    assertThat(createdTasks).hasSize(2);
    assertThat(createdTasks.get(1).getSuccessDependencyTaskIds()).isEqualTo("[11]");
    verify(taskService, never()).createWorkflowTask(any(), anyString(), eq("context"), anyString(),
        anyInt(), anyString(), anyBoolean(), anyList(), eq(42L));
  }

  @Test
  void rejectsHighRiskNodeWithoutExplicitApproval() {
    List<Map<String, Object>> steps =
        List.of(step("headers", "http_headers", 0, true, List.of(), Map.of()));
    stubSnapshot(steps);

    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .isInstanceOf(ApiException.class)
        .hasMessageContaining("高风险步骤未获得执行确认");
    verify(runs, never()).save(any());
  }

  @Test
  void sameLayerRunsSafeNodesInParallelThenEachApprovedNodeInIsolation() throws Exception {
    stubSnapshot(List.of(
        step("safe-a", "http_headers", 0, false, List.of(), Map.of()),
        step("safe-b", "http_security_check", 0, false, List.of(), Map.of("check", "cookies")),
        step("caution-c", "http_headers", 0, true, List.of(), Map.of()),
        step("caution-d", "http_security_check", 0, true, List.of(), Map.of("check", "cors"))));

    service.start(startRequest(List.of("caution-c", "caution-d"), List.of()));

    assertThat(createdDependencies.get("safe-a")).isEmpty();
    assertThat(createdDependencies.get("safe-b")).isEmpty();
    assertThat(createdDependencies.get("caution-c")).containsExactly(11L, 12L);
    assertThat(createdDependencies.get("caution-d")).containsExactly(11L, 12L, 13L);
    assertThat(createdTasks).extracting(SecurityTask::getWorkflowGroup).containsExactly(0, 0, 1, 2);
    assertThat(createdTasks).extracting(SecurityTask::getStatus)
        .containsExactly("PENDING", "PENDING", "BLOCKED", "BLOCKED");
    assertThat(createdTasks).extracting(SecurityTask::getSuccessDependencyTaskIds)
        .containsExactly("[]", "[]", "[]", "[]");
  }

  @Test
  void skippedOptionalTlsNeverBecomesAnApprovalTaskWaitingDependency() throws Exception {
    stubSnapshot(List.of(
        step("a-tls", "tls_config", 0, false, List.of(), Map.of()),
        step("b-headers", "http_headers", 0, false, List.of(), Map.of()),
        step("c-approved", "http_security_check", 0, true, List.of(), Map.of("check", "cookies"))));
    SecurityTask skipped = workflowTask(11L, "a-tls", "tls_config");
    skipped.setStatus("SKIPPED");
    when(taskService.createSkippedWorkflowTask(any(), anyString(), eq("a-tls"), anyString(),
        anyInt(), anyString(), anyBoolean(), anyList(), eq(42L), anyString()))
        .thenAnswer(invocation -> { createdTasks.add(skipped); return skipped; });

    service.start(startRequest(List.of("c-approved"), List.of("a-tls")));

    assertThat(createdDependencies.get("b-headers")).isEmpty();
    assertThat(createdDependencies.get("c-approved")).containsExactly(12L);
  }

  @Test
  void asymmetricSafeBranchesDoNotAcquireArtificialWaitingDependencies() throws Exception {
    stubSnapshot(List.of(
        step("a", "http_headers", 0, false, List.of(), Map.of()),
        step("b", "http_headers", 0, false, List.of(), Map.of()),
        step("c", "http_security_check", 1, false, List.of("a"), Map.of())));
    service.start(startRequest(List.of(), List.of()));
    assertThat(createdDependencies.get("c")).containsExactly(11L);
    assertThat(createdTasks.get(2).getSuccessDependencyTaskIds()).isEqualTo("[11]");
  }

  @Test
  void unavailableNodeMustBeExplicitlySkipped() throws Exception {
    List<Map<String, Object>> steps =
        List.of(step("scan", "nmap_service_scan", 0, false, List.of(), Map.of()));
    stubSnapshot(steps);
    when(dependencies.detect())
        .thenReturn(
            new SystemDependenciesResponse(
                "test",
                "test",
                "H2",
                List.of(new DependencyStatus("Nmap", "MISSING", "", "", true, "scanner", "", null, null))));

    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .isInstanceOf(ApiException.class)
        .hasMessageContaining("工作流存在不可用步骤");

    SecurityTask skipped = workflowTask(11L, "scan", "nmap_service_scan");
    skipped.setStatus("SKIPPED");
    when(taskService.createSkippedWorkflowTask(
            any(), anyString(), eq("scan"), anyString(), anyInt(), anyString(), anyBoolean(), anyList(), eq(42L), anyString()))
        .thenAnswer(
            invocation -> {
              createdTasks.add(skipped);
              return skipped;
            });

    WorkflowRunDtos.Detail detail = service.start(startRequest(List.of(), List.of("scan")));

    assertThat(detail.tasks()).extracting(SecurityTask::getStatus).containsExactly("SKIPPED");
    verify(taskService).createSkippedWorkflowTask(
        any(), anyString(), eq("scan"), anyString(), anyInt(), anyString(), anyBoolean(), anyList(), eq(42L), anyString());
  }

  @ParameterizedTest
  @ValueSource(strings = {"afrog_scan", "xray_scan"})
  void explicitPocDeselectionCannotBeExpandedToAllPocs(String toolCode) throws Exception {
    String dependencyName = "afrog_scan".equals(toolCode) ? "Afrog" : "Xray";
    when(dependencies.detect()).thenReturn(new SystemDependenciesResponse("test", "test", "H2",
        List.of(new DependencyStatus(dependencyName, "AVAILABLE", "test", "", true,
            "scanner", "", null, null))));
    stubSnapshot(List.of(step("scan", toolCode, 0, false, List.of(), Map.of("allPocs", false))));
    when(scannerPocs.resolve(
            eq(ScannerPocSelectionService.sourceForTool(toolCode)),
            eq(Map.of("allPocs", false)), eq(false)))
        .thenThrow(new ApiException("请至少选择一个 PoC"));

    WorkflowRunDtos.PreflightResponse preflight = service.preflight(
        new WorkflowRunDtos.SnapshotRequest(PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST));

    assertThat(preflight.issues()).singleElement()
        .satisfies(issue -> assertThat(issue.reason()).contains("全部 PoC 参数必须为 true"));
    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .hasMessageContaining("全部 PoC 参数必须为 true");
    assertThat(createdTasks).isEmpty();
    verify(runs, never()).save(any());
  }

  @Test
  void httpTargetReportsTlsNodeDuringPreflight() {
    List<Map<String, Object>> steps =
        List.of(step("tls", "tls_config", 0, false, List.of(), Map.of()));
    stubSnapshot(steps);

    WorkflowRunDtos.PreflightResponse response =
        service.preflight(
            new WorkflowRunDtos.SnapshotRequest(
                PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST));

    assertThat(response.issues())
        .singleElement()
        .satisfies(
            issue -> {
              assertThat(issue.nodeId()).isEqualTo("tls");
              assertThat(issue.toolCode()).isEqualTo("tls_config");
              assertThat(issue.reason())
                  .isEqualTo("目标上无法确认可访问的 HTTPS Web 服务地址(scheme:port)，TLS 检查不可用");
            });
  }

  @Test
  void httpTargetTlsNodeMustBeExplicitlySkipped() throws Exception {
    List<Map<String, Object>> steps =
        List.of(
            step("headers", "http_headers", 0, false, List.of(), Map.of()),
            step("tls", "tls_config", 1, false, List.of("headers"), Map.of()));
    stubSnapshot(steps);

    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of())))
        .isInstanceOf(ApiException.class)
        .hasMessageContaining("无法确认可访问的 HTTPS Web 服务地址");
    assertThat(createdTasks).isEmpty();

    SecurityTask skipped = workflowTask(12L, "tls", "tls_config");
    skipped.setStatus("SKIPPED");
    when(taskService.createSkippedWorkflowTask(
            any(), anyString(), eq("tls"), anyString(), anyInt(), anyString(), anyBoolean(), anyList(), eq(42L), anyString()))
        .thenAnswer(
            invocation -> {
              createdTasks.add(skipped);
              return skipped;
            });

    WorkflowRunDtos.Detail detail = service.start(startRequest(List.of(), List.of("tls")));

    assertThat(detail.tasks())
        .extracting(SecurityTask::getStatus)
        .containsExactly("PENDING", "SKIPPED");
    assertThat(createdRequests)
        .extracting(CreateTaskRequest::toolCode)
        .containsExactly("http_headers");
  }

  @Test
  void httpsTargetDoesNotReportTlsNodeDuringPreflight() {
    AuthorizedTarget target = new AuthorizedTarget();
    target.setId(TARGET_ID);
    target.setTargetValue("https://127.0.0.1:8443");
    target.setAllowedPorts("8443");
    when(targets.getCurrentlyAuthorized(TARGET_ID, PROJECT_ID)).thenReturn(target);
    when(webTargetResolver.tryResolve(target))
        .thenReturn(List.of(URI.create("https://127.0.0.1:8443")));
    List<Map<String, Object>> steps =
        List.of(step("tls", "tls_config", 0, false, List.of(), Map.of()));
    stubSnapshot(steps);

    WorkflowRunDtos.PreflightResponse response =
        service.preflight(
            new WorkflowRunDtos.SnapshotRequest(
                PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST));

    assertThat(response.issues()).isEmpty();
  }

  @Test
  void everyWebNodeInOnePreflightUsesTheSameTargetObservation() {
    stubSnapshot(List.of(
        step("headers", "http_headers", 0, false, List.of(), Map.of()),
        step("tls", "tls_config", 0, false, List.of(), Map.of())));
    when(webTargetResolver.tryResolve(any())).thenReturn(
        List.of(), List.of(URI.create("https://192.168.136.132/")));

    WorkflowRunDtos.PreflightResponse result = service.preflight(
        new WorkflowRunDtos.SnapshotRequest(PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST));

    assertThat(result.issues()).extracting(WorkflowRunDtos.NodeIssue::nodeId)
        .containsExactly("headers", "tls");
    assertThat(result.resolvedTargets()).isEmpty();
    verify(webTargetResolver, times(1)).tryResolve(any());
  }

  @Test
  void everyWebTaskInOneStartReceivesTheSameResolvedTarget() throws Exception {
    stubSnapshot(List.of(
        step("headers-a", "http_headers", 0, false, List.of(), Map.of()),
        step("headers-b", "http_headers", 0, false, List.of(), Map.of())));
    when(webTargetResolver.tryResolve(any())).thenReturn(
        List.of(URI.create("http://192.168.136.132/")), List.of());

    service.start(startRequest(List.of(), List.of()));

    assertThat(createdRequests).hasSize(2).allSatisfy(request ->
        assertThat(request.parameters()).containsEntry(
            WebTargetResolver.PARAM_RESOLVED_BASES, List.of("http://192.168.136.132/")));
    verify(webTargetResolver, times(1)).tryResolve(any());
  }

  @Test
  void changedAvailabilityRejectsReviewedSkipSetWithCurrentPreflightBeforeCreatingTasks() {
    stubSnapshot(List.of(
        step("headers", "http_headers", 0, false, List.of(), Map.of()),
        step("tls", "tls_config", 0, false, List.of(), Map.of())));
    when(webTargetResolver.tryResolve(any())).thenReturn(
        List.of(), List.of(URI.create("http://192.168.136.132/")));
    WorkflowRunDtos.PreflightResponse first = service.preflight(
        new WorkflowRunDtos.SnapshotRequest(PROJECT_ID, TARGET_ID, "workflow-1", 3L, DIGEST));
    assertThat(first.issues()).hasSize(2);

    assertThatThrownBy(() -> service.start(startRequest(List.of(),
        first.issues().stream().map(WorkflowRunDtos.NodeIssue::nodeId).toList())))
        .isInstanceOfSatisfying(WorkflowPreflightChangedException.class, ex -> {
          assertThat(ex.getMessage()).contains("重新预检并确认", "拒绝创建工作流");
          assertThat(ex.rejectedSkippedNodeIds()).containsExactly("headers");
          assertThat(ex.currentPreflight().issues()).extracting(WorkflowRunDtos.NodeIssue::nodeId)
              .containsExactly("tls");
          assertThat(ex.currentPreflight().workflowDigest()).isEqualTo(DIGEST);
          assertThat(ex.currentPreflight().resolvedTargets())
              .containsEntry("headers", List.of("http://192.168.136.132/"));
        });
    verify(runs, never()).save(any());
    assertThat(createdTasks).isEmpty();
    verify(webTargetResolver, times(2)).tryResolve(any());
  }

  @Test
  void unknownAndAvailableSkipIdsStillCannotCreateAWorkflow() {
    stubSnapshot(List.of(step("headers", "http_headers", 0, false, List.of(), Map.of())));
    assertThatThrownBy(() -> service.start(startRequest(List.of(), List.of("headers", "unknown"))))
        .isInstanceOfSatisfying(WorkflowPreflightChangedException.class, ex -> {
          assertThat(ex.rejectedSkippedNodeIds()).containsExactly("headers", "unknown");
          assertThat(ex.currentPreflight().issues()).isEmpty();
        });
    verify(runs, never()).save(any());
    assertThat(createdTasks).isEmpty();
  }

  @Test
  void stopCancelsEveryNonTerminalTaskAndMarksRunStopped() {
    WorkflowRun run = persistedRun("RUNNING");
    SecurityTask pending = workflowTask(11L, "root", "http_headers");
    pending.setStatus("PENDING");
    SecurityTask blocked = workflowTask(12L, "child", "http_security_check");
    blocked.setStatus("BLOCKED");
    createdTasks.addAll(List.of(pending, blocked));
    when(stopTransactions.begin(42L))
        .thenAnswer(
            ignored -> {
              run.setStatus("STOPPING");
              return run;
            });
    when(stopTransactions.finish(42L))
        .thenAnswer(
            ignored -> {
              run.setStatus("STOPPED");
              run.setProgress(100);
              return run;
            });
    when(taskService.cancel(any(Long.class)))
        .thenAnswer(
            invocation -> {
              Long taskId = invocation.getArgument(0);
              SecurityTask task =
                  createdTasks.stream().filter(item -> item.getId().equals(taskId)).findFirst().orElseThrow();
              task.setStatus("CANCELLED");
              return task;
            });

    WorkflowRunDtos.Detail detail = service.stop(42L);

    verify(taskService).cancel(11L);
    verify(taskService).cancel(12L);
    verify(stopTransactions).begin(42L);
    verify(stopTransactions).finish(42L);
    assertThat(detail.run().status()).isEqualTo("STOPPED");
    assertThat(detail.run().progress()).isEqualTo(100);
  }

  @Test
  void terminalEventCompletesRunAndClearOnlyHidesIt() throws Exception {
    var notifications = mock(com.bachelor.toolbox.notification.NotificationService.class);
    when(notifications.findingSeverities(List.of(11L))).thenReturn(List.of("HIGH"));
    service.setNotifications(notifications);
    WorkflowRun run = persistedRun("RUNNING");
    SecurityTask task = workflowTask(11L, "root", "http_headers");
    task.setStatus("SUCCESS");
    task.setResultJson("{\"findings\":[{\"severity\":\"CRITICAL\"}]}");
    task.setWorkflowRunId(42L);
    createdTasks.add(task);
    when(tasks.findById(11L)).thenReturn(Optional.of(task));
    when(runs.findById(42L)).thenReturn(Optional.of(run));
    when(runs.findByIdForUpdate(42L)).thenReturn(Optional.of(run));

    service.onTaskTerminal(new TaskTerminalEvent(11L));
    assertThat(run.getStatus()).isEqualTo("RUNNING");
    org.mockito.Mockito.verifyNoInteractions(notifications);
    service.refreshQueuedRuns(false);

    Transactional transaction =
        WorkflowRunService.class
            .getDeclaredMethod("refreshQueuedRuns", boolean.class)
            .getAnnotation(Transactional.class);

    assertThat(run.getStatus()).isEqualTo("COMPLETED");
    verify(notifications).publish(eq("workflow:42:COMPLETED"), eq(PROJECT_ID), eq(false),
        eq("workflow"), eq("success"), anyString(), anyString(), eq("/workflow?runId=42"), eq(List.of("HIGH")));
    service.onTaskTerminal(new TaskTerminalEvent(11L));
    service.refreshQueuedRuns(false);
    verify(notifications).findingSeverities(List.of(11L));
    org.mockito.Mockito.verifyNoMoreInteractions(notifications);
    assertThat(run.getFinishedAt()).isNotNull();
    assertThat(transaction.propagation()).isEqualTo(Propagation.REQUIRES_NEW);
    assertThat(
            WorkflowRunService.class
                .getDeclaredMethod("onTaskTerminal", TaskTerminalEvent.class)
                .isAnnotationPresent(Async.class))
        .isFalse();

    service.clear(42L);

    assertThat(run.getClearedAt()).isNotNull();
    verify(runs, times(2)).save(run);
    verify(tasks, never()).delete(any());
  }

  @Test
  void lateTerminalEventCannotRewriteStoppedRun() {
    var notifications = mock(com.bachelor.toolbox.notification.NotificationService.class);
    service.setNotifications(notifications);
    WorkflowRun run = persistedRun("STOPPED");
    SecurityTask task = workflowTask(11L, "root", "http_headers");
    task.setStatus("FAILED");
    createdTasks.add(task);
    when(tasks.findById(11L)).thenReturn(Optional.of(task));
    when(runs.findByIdForUpdate(42L)).thenReturn(Optional.of(run));

    service.onTaskTerminal(new TaskTerminalEvent(11L));
    service.refreshQueuedRuns(false);

    assertThat(run.getStatus()).isEqualTo("STOPPED");
    org.mockito.Mockito.verifyNoInteractions(notifications);
    verify(runs, never()).save(run);
  }

  @ParameterizedTest
  @ValueSource(strings = {"FAILED", "TIMEOUT", "SKIPPED"})
  void unsuccessfulWorkflowNotifiesOnceAfterAllChildrenFinish(String childStatus) {
    var notifications = mock(com.bachelor.toolbox.notification.NotificationService.class);
    when(notifications.findingSeverities(List.of(11L))).thenReturn(List.of("HIGH"));
    service.setNotifications(notifications);
    WorkflowRun run = persistedRun("RUNNING");
    SecurityTask task = workflowTask(11L, "root", "http_headers");
    task.setWorkflowRunId(42L);
    task.setStatus(childStatus);
    createdTasks.add(task);
    when(tasks.findById(11L)).thenReturn(Optional.of(task));
    when(runs.findByIdForUpdate(42L)).thenReturn(Optional.of(run));

    service.onTaskTerminal(new TaskTerminalEvent(11L));
    service.onTaskTerminal(new TaskTerminalEvent(11L));
    service.refreshQueuedRuns(false);
    service.onTaskTerminal(new TaskTerminalEvent(11L));
    service.refreshQueuedRuns(false);

    verify(notifications).publish(eq("workflow:42:PARTIAL_FAILED"), eq(PROJECT_ID), eq(false),
        eq("workflow"), eq("warning"), anyString(), anyString(), eq("/workflow?runId=42"), eq(List.of("HIGH")));
    verify(notifications).findingSeverities(List.of(11L));
    org.mockito.Mockito.verifyNoMoreInteractions(notifications);
  }

  private void stubSnapshot(List<Map<String, Object>> steps) {
    AgentWorkflowSpecService.WorkflowSnapshot snapshot = snapshot(steps);
    when(workflowSpecs.freezeSnapshot(PROJECT_ID, "workflow-1", 3L, DIGEST))
        .thenReturn(snapshot);
    when(workflowSpecs.executableSteps(snapshot)).thenReturn(steps);
  }

  private AgentWorkflowSpecService.WorkflowSnapshot snapshot(List<Map<String, Object>> steps) {
    return new AgentWorkflowSpecService.WorkflowSnapshot(
        "workflow-1",
        PROJECT_ID,
        3L,
        DIGEST,
        "admin",
        Instant.parse("2026-08-18T00:00:00Z"),
        Map.of("version", 1, "steps", steps),
        steps);
  }

  private WorkflowRunDtos.StartRequest startRequest(
      List<String> approvedNodeIds, List<String> skippedNodeIds) {
    return new WorkflowRunDtos.StartRequest(
        PROJECT_ID,
        TARGET_ID,
        "workflow-1",
        3L,
        DIGEST,
        approvedNodeIds,
        skippedNodeIds);
  }

  private Map<String, Object> step(
      String nodeId,
      String tool,
      int group,
      boolean requiresApproval,
      List<String> dependsOn,
      Map<String, Object> parameters) {
    Map<String, Object> step = new LinkedHashMap<>();
    step.put("nodeId", nodeId);
    step.put("tool", tool);
    step.put("label", nodeId);
    step.put("group", group);
    step.put("risk", requiresApproval ? "CAUTION" : "SAFE");
    step.put("requiresApproval", requiresApproval);
    step.put("dependsOnNodeIds", dependsOn);
    step.put("parameters", parameters);
    return step;
  }

  private SecurityTask workflowTask(Long id, String nodeId, String toolCode) {
    SecurityTask task = new SecurityTask();
    task.setId(id);
    task.setProjectId(PROJECT_ID);
    task.setTargetId(TARGET_ID);
    task.setToolCode(toolCode);
    task.setWorkflowNodeId(nodeId);
    task.setWorkflowRunId(42L);
    task.setProgress(0);
    return task;
  }

  private WorkflowRun persistedRun(String status) {
    WorkflowRun run = new WorkflowRun();
    run.setId(42L);
    run.setProjectId(PROJECT_ID);
    run.setTargetId(TARGET_ID);
    run.setWorkflowId("workflow-1");
    run.setWorkflowRevision(3L);
    run.setWorkflowDigest(DIGEST);
    run.setSpecJson("{}");
    run.setStatus(status);
    run.setProgress(0);
    return run;
  }

  private SystemDependenciesResponse availableDependencies() {
    return new SystemDependenciesResponse(
        "test",
        "test",
        "H2",
        List.of(new DependencyStatus("Nmap", "AVAILABLE", "1", "nmap", true, "scanner", "", null, null)));
  }
}
