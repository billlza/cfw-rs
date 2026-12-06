import CFWCredentialTransport
import CFWCredentialVault
import CryptoKit
import Foundation
@preconcurrency import NetworkExtension
@preconcurrency import SystemExtensions
import Testing

@testable import CFWAppleNetwork
@testable import CFWNativeBridge
@testable import CFWSharedProtocol

// Integration coverage for task 9.12 (Host / NativeBridge start commands): the
// serialized coordinator's `startSystemProxy` and `startTunnel` command paths are
// driven end to end through `execute(_:)` to prove:
//   - registration denial fails closed BEFORE any preference/network mutation, with
//     no runtime-byte transfer, no owner start, and no fallback to the other mode;
//   - an owner is returned Active only when the Global Authority's machine-wide
//     ownership observation agrees EXACTLY with the effective owner descriptor
//     (lease / context / digest / owner-ready / OS state); any lease disagreement
//     fails closed and never activates or falls back;
//   - a stop that cannot prove the effective OS descriptor is ambiguous, never Active.
// ProxyAgent / Packet Tunnel / Authority mutations live behind injected in-memory
// seams. Some fixtures retain the default maintainer's read-only SM metadata
// queries; the concurrency handshakes below inject their maintainer as well.
// The public command request/response contract is unchanged.
//
// This complements (and does not duplicate) `ActiveAgreementTests`, which drives the
// read-only `queryStatus` agreement matrix, and `CutoverPreflightTests`, which drives
// the preflight (never-start) path.

private enum NativeFixtureWaitError: Error, Equatable { case deadlineExceeded, injectedFailure }
private enum NativeFixtureBlockPoint: CaseIterable { case snapshot, authorization, installation }
private enum NativeFixtureReadinessFailure: CaseIterable { case deadline, cancellation }

/// A bounded single-wait promise using the production callback gate's existing
/// first-terminal-result, early-completion and cancellation semantics.
private final class NativeFixturePromise<Value: Sendable>: Sendable {
  private let gate = CallbackContinuationGate<Value>()

  func finish(_ result: Result<Value, Error>) { gate.finish(result) }

  func wait(
    deadline: CallbackDeadlineScheduler = .init(timeout: .seconds(5))
  ) async throws -> Value {
    try Task.checkCancellation()
    var cancelDeadline: CallbackDeadlineScheduler.Cancel?
    defer { cancelDeadline?() }
    let value = try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        gate.install(continuation)
        guard !Task.isCancelled else {
          gate.finish(.failure(CancellationError()))
          return
        }
        guard gate.beginOperation() else { return }
        cancelDeadline = deadline.schedule { [weak gate] in
          gate?.finish(.failure(NativeFixtureWaitError.deadlineExceeded))
        }
      }
    } onCancel: {
      gate.finish(.failure(CancellationError()))
    }
    try Task.checkCancellation()
    return value
  }
}

/// Each fixture pauses once. Entry is observable, release is remembered even
/// before entry, and cancellation/deadlines use the same single-resume gate.
private final class NativeFixtureHandshake: Sendable {
  private let entered = NativeFixturePromise<Void>()
  private let released = NativeFixturePromise<Void>()

  func enter() async throws {
    try Task.checkCancellation()
    entered.finish(.success(()))
    try await released.wait()
  }

  func waitUntilEntered(
    deadline: CallbackDeadlineScheduler = .init(timeout: .seconds(5))
  ) async throws {
    try await entered.wait(deadline: deadline)
  }

  func release() { released.finish(.success(())) }

  func cancel() {
    entered.finish(.failure(CancellationError()))
    released.finish(.failure(CancellationError()))
  }
}

/// Readiness is a prerequisite, not an expectation after which execution may
/// continue. Any prerequisite/body failure cancels and drains the exact task.
private func whileNativeFixtureBlocked<Value: Sendable>(
  at handshake: NativeFixtureHandshake,
  readinessDeadline: CallbackDeadlineScheduler = .init(timeout: .seconds(5)),
  operation: @escaping @Sendable () async throws -> Value,
  body: () async throws -> Void
) async throws -> Value {
  let task = Task { try await operation() }
  do {
    try await handshake.waitUntilEntered(deadline: readinessDeadline)
    try await body()
    handshake.release()
    return try await task.value
  } catch {
    task.cancel()
    handshake.cancel()
    _ = await task.result
    throw error
  }
}

private final class NativeCleanupEventLog: @unchecked Sendable {
  private let lock = NSLock()
  private var values: [String] = []
  func append(_ value: String) { lock.withLock { values.append(value) } }
  func removeAll() { lock.withLock { values.removeAll() } }
  var events: [String] { lock.withLock { values } }
}

// MARK: - Fakes

private actor RecordingSystemProxyStartPreparer: SystemProxyStartPreparing {
  private(set) var prepareCalls = 0
  private(set) var cancelCalls = 0
  private let failPreparation: Bool
  private let cancelError: AuthorityDomainError?

  init(failPreparation: Bool = false, cancelError: AuthorityDomainError? = nil) {
    self.failPreparation = failPreparation
    self.cancelError = cancelError
  }

  func prepareSystemProxyStart(
    configuration: Data,
    descriptor: ConfigurationDescriptor
  ) throws -> HostPreparedSystemProxyStart {
    guard !configuration.isEmpty, descriptor.slot.isProxyAgent else {
      throw AppleNetworkError.invalidConfigurationSlot
    }
    prepareCalls += 1
    if failPreparation { throw AuthorityDomainError(code: .invalidMessage) }
    let operation = try OperationContext(
      operationID: AuthorityIdentifier(UUID()),
      root: RootContext(
        installationID: AuthorityIdentifier(descriptor.installationID),
        epoch: descriptor.epoch,
        generation: descriptor.generation),
      mode: descriptor.slot.authorityMode,
      configSHA256: descriptor.sha256,
      identitySHA256: descriptor.identitySHA256,
      ownerUID: 501,
      authorityRevision: 1)
    return HostPreparedSystemProxyStart(
      context: try ProxyOwnerContext(
        operation: operation,
        leaseID: AuthorityIdentifier(UUID())),
      capability: try OwnerCapability(
        copying: Data(repeating: 0x5, count: AuthorityV1Limits.capabilityBytes)))
  }

  func cancelSystemProxyStart(
    _ prepared: HostPreparedSystemProxyStart
  ) throws {
    cancelCalls += 1
    prepared.erase()
    if let cancelError { throw cancelError }
  }

  func counters() -> (prepare: Int, cancel: Int) {
    (prepareCalls, cancelCalls)
  }
}

private actor StartableProxyAgent: ProxyAgentTransporting {
  func testProfileProxies(
    configuration: Data, proxies: [String], timeoutMS: UInt16, targetURL: String,
    expectedStatus: String
  ) async throws
    -> [ProfileProxyDelay]
  {
    throw ProxyAgentHostError.malformedResponse
  }

  private(set) var authorizationCalls = 0
  func authorizeSystemProxy(restorationOnly: Bool) async throws { authorizationCalls += 1 }
  private let descriptor: ConfigurationDescriptor
  private let registrationError: ProxyAgentHostError?
  private let blocksSnapshot: Bool
  private let snapshotAdmission: NativeFixtureHandshake?
  nonisolated let snapshotHandshake = NativeFixtureHandshake()
  private var snapshotSequence: [EngineSnapshot]
  private let snapshotErrorAt: Int?
  private var registered: Bool
  private var runtimeFailed = false
  private var failureOmitsDescriptor = false
  private var ended = false
  private var reported: EngineSnapshot?
  private var stopFailures: [ProxyAgentHostError]
  private var restoreBeforeStopFailures: [ProxyAgentHostError]
  private let events: NativeCleanupEventLog?
  /// The configuration of each restore before a stop, in order.
  private(set) var restoresBeforeStop: [ConfigurationDescriptor] = []
  private(set) var ensureCalls = 0
  private(set) var snapshotCalls = 0
  private(set) var startCalls = 0
  private(set) var stopCalls = 0
  private(set) var startContexts: [ProxyOwnerContext] = []
  private(set) var startConfigurationDigests: [String] = []

  /// Each stop throws the next of `stopFailures`, and each restore before a
  /// stop the next of `restoreBeforeStopFailures`; once none is left, they
  /// succeed.
  init(
    descriptor: ConfigurationDescriptor,
    registrationError: ProxyAgentHostError? = nil,
    initiallyRegistered: Bool = true,
    blocksSnapshot: Bool = false,
    snapshotAdmission: NativeFixtureHandshake? = nil,
    snapshotSequence: [EngineSnapshot] = [],
    snapshotErrorAt: Int? = nil,
    stopFailures: [ProxyAgentHostError] = [],
    restoreBeforeStopFailures: [ProxyAgentHostError] = [],
    events: NativeCleanupEventLog? = nil
  ) {
    self.descriptor = descriptor
    self.registrationError = registrationError
    registered = initiallyRegistered
    self.blocksSnapshot = blocksSnapshot
    self.snapshotAdmission = snapshotAdmission
    self.snapshotSequence = snapshotSequence
    self.snapshotErrorAt = snapshotErrorAt
    self.stopFailures = stopFailures
    self.restoreBeforeStopFailures = restoreBeforeStopFailures
    self.events = events
  }

  func registrationStatus() -> ProxyAgentRegistrationStatus {
    if registrationError != nil { return .requiresApproval }
    return registered ? .enabled : .notRegistered
  }

  func ensureRegistered() throws {
    ensureCalls += 1
    if let registrationError { throw registrationError }
    registered = true
  }

  func start(
    configuration: Data,
    descriptor: ConfigurationDescriptor,
    authorization: HostPreparedSystemProxyStart
  ) throws {
    try descriptor.validateConfigurationBytes(configuration)
    let context = authorization.context
    guard
      context.operation.root.installationID.rawValue == descriptor.installationID,
      context.operation.root.epoch == descriptor.epoch,
      context.operation.root.generation == descriptor.generation,
      context.operation.configSHA256 == descriptor.sha256,
      context.operation.identitySHA256 == descriptor.identitySHA256
    else {
      authorization.erase()
      throw ProxyAgentHostError.malformedResponse
    }
    var capability = try authorization.consumeCapabilityData()
    defer {
      capability.resetBytes(in: capability.startIndex..<capability.endIndex)
      capability.removeAll(keepingCapacity: false)
    }
    guard capability.count == AuthorityV1Limits.capabilityBytes else {
      throw ProxyAgentHostError.malformedResponse
    }
    startContexts.append(context)
    startConfigurationDigests.append(
      SHA256.hash(data: configuration).map { String(format: "%02x", $0) }.joined())
    startCalls += 1
  }
  func stop(configuration: ConfigurationDescriptor) throws {
    stopCalls += 1
    events?.append("proxy-stop")
    if !stopFailures.isEmpty { throw stopFailures.removeFirst() }
  }

  func restoreSettingsBeforeStop(configuration: ConfigurationDescriptor) throws {
    restoresBeforeStop.append(configuration)
    events?.append("restore-before-stop")
    if !restoreBeforeStopFailures.isEmpty { throw restoreBeforeStopFailures.removeFirst() }
  }

  func snapshot() async throws -> EngineSnapshot {
    snapshotCalls += 1
    if let snapshotAdmission { try await snapshotAdmission.enter() }
    if blocksSnapshot {
      try await snapshotHandshake.enter()
    }
    guard registered else { throw ProxyAgentHostError.registrationUnavailable }
    if snapshotCalls == snapshotErrorAt {
      throw ProxyAgentHostError.transportUnavailable("Injected snapshot failure")
    }
    if let reported { return reported }
    if let snapshot = snapshotSequence.first {
      if snapshotSequence.count > 1 { snapshotSequence.removeFirst() }
      return snapshot
    }
    guard startCalls > 0 && stopCalls == 0 && !ended else { return .off }
    if runtimeFailed {
      return try EngineSnapshot(
        mode: descriptor.slot.engineMode,
        state: .failed(
          EngineFailure(
            code: "runtime-failed", message: "Runtime stopped unexpectedly.", isRetryable: false)),
        configuration: failureOmitsDescriptor ? nil : descriptor, sequence: 2)
    }
    return .proxyActive(configuration: descriptor, sequence: 1)
  }

  func simulateExistingActiveSession() { startCalls = 1 }

  /// The ProxyAgent ended, for example after an engine it could not close; its
  /// successor holds no session.
  func simulateEnded() { ended = true }

  /// Every snapshot reports `snapshot` until it is nil again.
  func report(_ snapshot: EngineSnapshot?) { reported = snapshot }

  func simulateRuntimeFailure(omittingDescriptor: Bool = false) {
    runtimeFailed = true
    failureOmitsDescriptor = omittingDescriptor
  }

  func validateConfiguration(_ configuration: Data, descriptor: ConfigurationDescriptor) throws {}

  func counters() -> (ensure: Int, snapshot: Int, start: Int, stop: Int) {
    (ensureCalls, snapshotCalls, startCalls, stopCalls)
  }
  func releaseSnapshot() { snapshotHandshake.release() }
  func authorizedContexts() -> [ProxyOwnerContext] { startContexts }
  func transferredConfigurationDigests() -> [String] { startConfigurationDigests }
}

private enum FailedStartRetryFault: CaseIterable, Equatable, Sendable {
  case ownerObservation
  case ownerStop
  case globalOffObservation
}

private actor FailedStartProxyAgent: ProxyAgentTransporting {
  func testProfileProxies(
    configuration: Data, proxies: [String], timeoutMS: UInt16, targetURL: String,
    expectedStatus: String
  ) async throws
    -> [ProfileProxyDelay]
  {
    throw ProxyAgentHostError.malformedResponse
  }

  func authorizeSystemProxy(restorationOnly: Bool) async throws {}
  private let descriptor: ConfigurationDescriptor
  private let failure: EngineFailure
  private var remainingSnapshotFailures: Int
  private var remainingStopFailures: Int
  private var remainingSessionlessStops: Int
  private var failed = false
  private var stopped = false
  private(set) var startCalls = 0
  private(set) var stopCalls = 0
  private(set) var restoresBeforeStop = 0

  /// The first `sessionlessStops` stops reply as a ProxyAgent with no record of the stop.
  init(
    descriptor: ConfigurationDescriptor,
    fault: FailedStartRetryFault?,
    failure: EngineFailure = EngineFailure(
      code: "mixed-endpoint-in-use",
      message: "The mixed listener endpoint is already in use.",
      isRetryable: false),
    sessionlessStops: Int = 0
  ) {
    self.descriptor = descriptor
    self.failure = failure
    remainingSnapshotFailures = fault == .ownerObservation ? 1 : 0
    remainingStopFailures = fault == .ownerStop ? 1 : 0
    remainingSessionlessStops = sessionlessStops
  }

  func registrationStatus() -> ProxyAgentRegistrationStatus { .enabled }
  func ensureRegistered() {}

  func start(
    configuration: Data,
    descriptor: ConfigurationDescriptor,
    authorization: HostPreparedSystemProxyStart
  ) throws {
    try descriptor.validateConfigurationBytes(configuration)
    startCalls += 1
    failed = true
    throw ProxyAgentHostError.agentFailure(failure)
  }

  func restoreSettingsBeforeStop(configuration: ConfigurationDescriptor) throws {
    restoresBeforeStop += 1
    guard configuration == descriptor else {
      throw ProxyAgentHostError.responseMismatch
    }
  }

  func stop(configuration: ConfigurationDescriptor) throws {
    stopCalls += 1
    guard configuration == descriptor else {
      throw ProxyAgentHostError.responseMismatch
    }
    if remainingStopFailures > 0 {
      remainingStopFailures -= 1
      throw ProxyAgentHostError.transportUnavailable("injected owner stop failure")
    }
    if remainingSessionlessStops > 0 {
      remainingSessionlessStops -= 1
      throw ProxyAgentHostError.agentFailure(
        EngineFailure(
          .agent(.stopWithoutSession),
          message: "System Proxy holds no session for the stopped generation."))
    }
    stopped = true
  }

  func snapshot() throws -> EngineSnapshot {
    if remainingSnapshotFailures > 0 {
      remainingSnapshotFailures -= 1
      throw ProxyAgentHostError.transportUnavailable("injected owner observation failure")
    }
    return failed && !stopped
      ? .proxyFailed(failure, configuration: descriptor, sequence: 1)
      : .off
  }

  func validateConfiguration(
    _ configuration: Data,
    descriptor: ConfigurationDescriptor
  ) throws {}

  func counters() -> (start: Int, stop: Int) { (startCalls, stopCalls) }
}

private actor StartableTunnelHost: TunnelHostBridging {
  private(set) var authorizationCalls = 0
  nonisolated let authorizationHandshake = NativeFixtureHandshake()
  private let blocksAuthorization: Bool
  private let authorizationError: AppleNetworkError?
  func authorizeTunnelConfiguration(_ descriptor: ConfigurationDescriptor) async throws {
    #expect(descriptor == self.descriptor)
    authorizationCalls += 1
    if blocksAuthorization {
      try await authorizationHandshake.enter()
    }
    if let authorizationError { throw authorizationError }
  }
  private let expectedInjectedConfiguration: Data?
  private let descriptor: ConfigurationDescriptor
  private let recoveryStatus: RecoveryManagedTunnelStatus
  private let startError: AppleNetworkError?
  private let installResult: SystemExtensionInstallResult
  private let installError: AppleNetworkError?
  private let cleanupEvents: NativeCleanupEventLog?
  private let failedStartSnapshot: EngineFailure?
  private let reportsAsynchronousStartFailure: Bool
  private let staysStarting: Bool
  private let startPendingPreferenceDescriptor: ConfigurationDescriptor?
  private var remainingSnapshotFailures: Int
  private var snapshotCalls = 0
  private let snapshotHook: @Sendable (Int) -> Void
  private(set) var installCalls = 0
  private(set) var cancelInstallCalls = 0
  private(set) var startCalls = 0
  private(set) var stopCalls = 0
  private var started = false
  private var failedOwnerPresent = false
  private var managerReplaced = false
  private var pendingPreferenceDescriptor: ConfigurationDescriptor?
  private var remainingCompensationFailures: Int
  private(set) var compensationCalls = 0
  private(set) var finishCompensationCalls = 0
  private var asksWhetherGenerationPassed = false
  /// What compensation learned each time it asked whether the Authority passed
  /// the generation, once a test has it ask.
  private(set) var generationPassedAnswers: [Bool] = []

  init(
    descriptor: ConfigurationDescriptor,
    recoveryStatus: RecoveryManagedTunnelStatus = .disconnected,
    startError: AppleNetworkError? = nil,
    installResult: SystemExtensionInstallResult = .completed,
    installError: AppleNetworkError? = nil,
    pendingPreferenceDescriptor: ConfigurationDescriptor? = nil,
    startPendingPreferenceDescriptor: ConfigurationDescriptor? = nil,
    cleanupEvents: NativeCleanupEventLog? = nil,
    failedStartSnapshot: EngineFailure? = nil,
    reportsAsynchronousStartFailure: Bool = false,
    staysStarting: Bool = false,
    snapshotFailures: Int = 0,
    compensationFailures: Int = 0,
    expectedInjectedConfiguration: Data? = nil,
    blocksAuthorization: Bool = false,
    authorizationError: AppleNetworkError? = nil,
    snapshotHook: @escaping @Sendable (Int) -> Void = { _ in }
  ) {
    self.blocksAuthorization = blocksAuthorization
    self.authorizationError = authorizationError
    self.snapshotHook = snapshotHook
    self.expectedInjectedConfiguration = expectedInjectedConfiguration
    self.descriptor = descriptor
    self.recoveryStatus = recoveryStatus
    self.startError = startError
    self.installResult = installResult
    self.installError = installError
    self.pendingPreferenceDescriptor = pendingPreferenceDescriptor
    self.startPendingPreferenceDescriptor = startPendingPreferenceDescriptor
    self.cleanupEvents = cleanupEvents
    self.failedStartSnapshot = failedStartSnapshot
    self.reportsAsynchronousStartFailure = reportsAsynchronousStartFailure
    self.staysStarting = staysStarting
    remainingSnapshotFailures = snapshotFailures
    remainingCompensationFailures = compensationFailures
  }

  func installTunnel() throws -> SystemExtensionInstallResult {
    installCalls += 1
    if let installError { throw installError }
    return installResult
  }
  func cancelTunnelInstallationWait() { cancelInstallCalls += 1 }

  func startTunnel(
    configuration: Data,
    descriptor: ConfigurationDescriptor,
    credentialPayload: Data?
  ) throws {
    let authorityDescriptor = try AuthorityConfigurationDescriptor(
      byteCount: UInt32(descriptor.byteCount), configSHA256: descriptor.sha256,
      identitySHA256: descriptor.identitySHA256,
      credentialAudience: descriptor.credentialAudience,
      credentialSlots: descriptor.credentialSlots, tunnelOptions: descriptor.tunnelOptions)
    let material = try AuthoritySecretPayloadCodec.decode(
      credentialPayload, descriptor: authorityDescriptor)
    defer { material.erase() }
    let entries = try material.slots.map { slot in
      try slot.withUnsafeBytes {
        try CredentialMaterialEntry(reference: slot.reference, secret: Data($0))
      }
    }
    var credentials = try CredentialMaterial(entries: entries)
    defer { credentials.erase() }
    let filled = try CredentialInjector.inject(
      template: configuration, slots: descriptor.credentialSlots, material: credentials)
    if let expectedInjectedConfiguration {
      #expect(
        try JSONSerialization.jsonObject(with: filled) as? NSDictionary
          == JSONSerialization.jsonObject(with: expectedInjectedConfiguration) as? NSDictionary)
    }
    startCalls += 1
    if let startPendingPreferenceDescriptor {
      pendingPreferenceDescriptor = startPendingPreferenceDescriptor
    }
    if let startError {
      failedOwnerPresent = failedStartSnapshot != nil
      throw startError
    }
    started = true
    failedOwnerPresent = reportsAsynchronousStartFailure && failedStartSnapshot != nil
  }

  func stopTunnel(expectedConfiguration: ConfigurationDescriptor) throws {
    stopCalls += 1
    // As HostBridge: no manager of the stop's configuration is left to stop.
    if managerReplaced { throw AppleNetworkError.staleStopRequest }
    started = false
    failedOwnerPresent = false
  }

  /// A later start wrote its own manager over this one, so every stop of this
  /// configuration is stale; the session this manager ran ended unless
  /// `sessionRuns`.
  func replaceManager(sessionRuns: Bool) {
    managerReplaced = true
    if !sessionRuns {
      started = false
      failedOwnerPresent = false
    }
  }

  func snapshot() throws -> EngineSnapshot {
    snapshotCalls += 1
    snapshotHook(snapshotCalls)
    if remainingSnapshotFailures > 0 {
      remainingSnapshotFailures -= 1
      throw AppleNetworkError.providerMessageFailed("injected owner observation failure")
    }
    if failedOwnerPresent, let failedStartSnapshot {
      return .tunnelFailed(failedStartSnapshot, configuration: descriptor, sequence: 1)
    }
    guard started else { return .off }
    return staysStarting
      ? .tunnelStarting(configuration: descriptor, sequence: 1)
      : .tunnelActive(configuration: descriptor, sequence: 1)
  }

  func recoveryManagedTunnelStatus() -> RecoveryManagedTunnelStatus {
    recoveryStatus
  }

  func simulateRuntimeFailure() {
    started = false
    failedOwnerPresent = true
  }

  func hasManagedTunnelConfiguration() -> Bool { false }
  func managedTunnelConfiguration() -> ConfigurationDescriptor? { nil }
  func pendingPreferenceMutationConfiguration() -> ConfigurationDescriptor? {
    pendingPreferenceDescriptor
  }
  func compensatePendingPreferenceMutation(
    expectedConfiguration: ConfigurationDescriptor,
    revokePreparation: @escaping @Sendable () async throws -> Void,
    generationPassed: @escaping @Sendable () async throws -> Bool
  ) async throws -> Bool {
    guard pendingPreferenceDescriptor == expectedConfiguration else { return false }
    try await revokePreparation()
    if asksWhetherGenerationPassed {
      generationPassedAnswers.append(try await generationPassed())
    }
    if remainingCompensationFailures > 0 {
      remainingCompensationFailures -= 1
      throw AppleNetworkError.tunnelStopTimedOut
    }
    compensationCalls += 1
    started = false
    // HostBridge forgets the started configuration when it compensates, so it
    // no longer reports the provider's last disconnect error.
    failedOwnerPresent = false
    cleanupEvents?.append("compensate-preferences")
    return true
  }
  func finishPreferenceCompensation(
    expectedConfiguration: ConfigurationDescriptor
  ) async throws {
    guard pendingPreferenceDescriptor == expectedConfiguration else { return }
    finishCompensationCalls += 1
    pendingPreferenceDescriptor = nil
    cleanupEvents?.append("finish-preferences")
  }
  func completePreferenceMutation(
    expectedConfiguration: ConfigurationDescriptor
  ) {}

  func counters() -> (install: Int, start: Int, stop: Int) {
    (installCalls, startCalls, stopCalls)
  }
  func cancelInstallCount() -> Int { cancelInstallCalls }
  func compensationCounts() -> (compensate: Int, finish: Int) {
    (compensationCalls, finishCompensationCalls)
  }
  func injectPendingPreferenceMutation(_ descriptor: ConfigurationDescriptor) {
    pendingPreferenceDescriptor = descriptor
  }
  /// Has compensation ask whether the Authority passed the generation, as the
  /// real one does once it finds another installation's preferences.
  func askWhetherGenerationPassed() { asksWhetherGenerationPassed = true }
}

/// Holds the first installation callback open until the test releases it as a
/// typed timeout, then completes the exact-generation retry. This exercises the
/// coordinator mutation lifetime without relying on a real System Extension.
private actor BlockingRetryableInstallationTunnelHost: TunnelHostBridging {
  func authorizeTunnelConfiguration(_ descriptor: ConfigurationDescriptor) throws {
    throw AppleNetworkError.providerDidNotRespond
  }
  private let descriptor: ConfigurationDescriptor
  nonisolated let installationHandshake = NativeFixtureHandshake()
  private(set) var installCalls = 0

  init(descriptor: ConfigurationDescriptor) {
    self.descriptor = descriptor
  }

  func installTunnel() async throws -> SystemExtensionInstallResult {
    installCalls += 1
    if installCalls == 1 {
      try await installationHandshake.enter()
      throw AppleNetworkError.systemExtensionInstallationTimedOut
    }
    return .completed
  }

  func cancelTunnelInstallationWait() {}
  func startTunnel(
    configuration: Data,
    descriptor: ConfigurationDescriptor,
    credentialPayload: Data?
  ) {}
  func stopTunnel(expectedConfiguration: ConfigurationDescriptor) {}
  func snapshot() -> EngineSnapshot { .off }
  func recoveryManagedTunnelStatus() -> RecoveryManagedTunnelStatus { .disconnected }
  func hasManagedTunnelConfiguration() -> Bool { false }
  func managedTunnelConfiguration() -> ConfigurationDescriptor? { nil }
  func pendingPreferenceMutationConfiguration() -> ConfigurationDescriptor? { nil }
  func compensatePendingPreferenceMutation(
    expectedConfiguration: ConfigurationDescriptor,
    revokePreparation: @escaping @Sendable () async throws -> Void,
    generationPassed: @escaping @Sendable () async throws -> Bool
  ) async throws -> Bool { false }
  func finishPreferenceCompensation(
    expectedConfiguration: ConfigurationDescriptor
  ) async throws {}
  func completePreferenceMutation(
    expectedConfiguration: ConfigurationDescriptor
  ) {}
}

/// Reports an exact Authority ownership observation. Concrete production inspectors
/// override the default coarse derivation; this stub returns the exact observation
/// so start-path activation agreement can be exercised deterministically.
private struct FixedEngineLease: NativeEngineLeaseInspecting {
  let observation: AuthorityOwnershipObservation
  func isAvailable() async throws -> Bool { observation.state == .off }
  func authorityOwnership() async throws -> AuthorityOwnershipObservation { observation }
  func beginStop(
    for descriptor: ConfigurationDescriptor
  ) async throws -> NativeAuthorityStopContext {
    throw NativeBridgeExecutionError.failure(.unavailable, "unused stop boundary")
  }
  func completeStop(_ context: NativeAuthorityStopContext) async throws {
    throw NativeBridgeExecutionError.failure(.unavailable, "unused stop boundary")
  }
}

/// Reports the running ProxyAgent as an earlier build than this app's, as in
/// the window before an update replaces it, or an inspection that fails.
private struct EarlierProxyBuildObserver: CurrentAppServiceBuildObserving {
  let fails: Bool

  func inspect() throws -> CurrentAppServiceBuildInspection {
    if fails { throw CurrentAppServiceBuildError.identityUnavailable }
    let current = try CurrentAppServiceCodeIdentity(
      build: 50010, cdHash: Data(repeating: 0x42, count: 20))
    let earlier = try CurrentAppServiceCodeIdentity(
      build: 50009, cdHash: Data(repeating: 0x41, count: 20))
    return .init(
      proxy: CurrentAppServiceBuildObservation(
        registration: .enabled, runningCode: earlier, expectedCode: current),
      authority: CurrentAppServiceBuildObservation(
        registration: .enabled, runningCode: current, expectedCode: current))
  }
}

/// An Authority whose lease another user holds: this Host cannot observe it.
private struct ConflictingEngineLease: NativeEngineLeaseInspecting {
  func isAvailable() async throws -> Bool { false }
  func authorityOwnership() async throws -> AuthorityOwnershipObservation {
    throw AuthorityDomainError(code: .globalLeaseConflict)
  }
  func beginStop(
    for descriptor: ConfigurationDescriptor
  ) async throws -> NativeAuthorityStopContext {
    throw AuthorityDomainError(code: .globalLeaseConflict)
  }
  func completeStop(_ context: NativeAuthorityStopContext) async throws {
    throw AuthorityDomainError(code: .globalLeaseConflict)
  }
}

/// The installation, epoch and generation a replay cursor names.
private struct FakeReplayCursor: Equatable {
  let installationID: UUID
  let epoch: UInt64
  let generation: UInt64

  init(_ context: EngineCommandContext) {
    installationID = context.installationID
    epoch = context.configEpoch
    generation = context.generation
  }

  init(_ lease: AuthorityLeaseAgreement) {
    installationID = lease.installationID
    epoch = lease.epoch
    generation = lease.generation
  }

  init(_ root: RootContext) {
    installationID = root.installationID.rawValue
    epoch = root.epoch
    generation = root.generation
  }

  init(_ descriptor: ConfigurationDescriptor) {
    installationID = descriptor.installationID
    epoch = descriptor.epoch
    generation = descriptor.generation
  }
}

/// Moves a recording Authority's replay cursor as each System Proxy
/// preparation the preparer grants does, so the fake's cursor names the
/// generation the Authority's would.
private struct CursorAdvancingSystemProxyStartPreparer: SystemProxyStartPreparing {
  let preparer: any SystemProxyStartPreparing
  let lease: RecordingEngineLease

  func prepareSystemProxyStart(
    configuration: Data,
    descriptor: ConfigurationDescriptor
  ) async throws -> HostPreparedSystemProxyStart {
    let prepared = try await preparer.prepareSystemProxyStart(
      configuration: configuration, descriptor: descriptor)
    await lease.prepared(descriptor)
    return prepared
  }

  func cancelSystemProxyStart(_ prepared: HostPreparedSystemProxyStart) async throws {
    try await preparer.cancelSystemProxyStart(prepared)
  }
}

private actor RecordingEngineLease: NativeEngineLeaseInspecting {
  private var observation: AuthorityOwnershipObservation
  private var remainingBeginFailures: Int
  private var remainingCompleteFailures: Int
  private var remainingOwnershipFailures: Int
  private let recoveredStop: NativeRecoveredStop?
  private let completeError: AuthorityDomainError?
  private let completeFailureCommits: Bool
  private let cancelPreparedResult: Bool
  private let cleanupEvents: NativeCleanupEventLog?
  private var stopContext: NativeAuthorityStopContext?
  /// The generation the replay cursor names. Preparing a start moves it to
  /// that start's generation, so an Authority that holds a lease names the
  /// lease's generation from the start.
  private var cursor: FakeReplayCursor?
  /// The lease this fake started with reached Off through its own completion
  /// or reconciliation, or a later start passed it, so no stop can order it
  /// any more.
  private var leaseEnded = false
  private var stopResolutionFailure: AuthorityDomainError?
  private(set) var beginCalls = 0
  private(set) var completeCalls = 0
  private(set) var reconcileCalls = 0
  private(set) var recoverCalls = 0
  private(set) var cancelPreparedCalls = 0

  init(
    observation: AuthorityOwnershipObservation,
    beginFailures: Int = 0,
    completeFailures: Int = 0,
    ownershipFailures: Int = 0,
    recoveredStop: NativeRecoveredStop? = nil,
    completeError: AuthorityDomainError? = nil,
    completeFailureCommits: Bool = false,
    cancelPreparedResult: Bool = false,
    cleanupEvents: NativeCleanupEventLog? = nil,
    replayContext: EngineCommandContext? = nil
  ) {
    self.observation = observation
    remainingBeginFailures = beginFailures
    remainingCompleteFailures = completeFailures
    remainingOwnershipFailures = ownershipFailures
    self.recoveredStop = recoveredStop
    self.completeError = completeError
    self.completeFailureCommits = completeFailureCommits
    self.cancelPreparedResult = cancelPreparedResult
    self.cleanupEvents = cleanupEvents
    cursor =
      replayContext.map(FakeReplayCursor.init(_:)) ?? observation.lease.map(FakeReplayCursor.init)
  }

  func isAvailable() -> Bool { observation.state == .off }

  func authorityOwnership() throws -> AuthorityOwnershipObservation {
    if remainingOwnershipFailures > 0 {
      remainingOwnershipFailures -= 1
      throw NativeBridgeExecutionError.failure(
        .unavailable,
        "Injected Authority ownership observation failure.")
    }
    return observation
  }

  func reconcileOff(
    managedTunnel: RecoveryManagedTunnelStatus
  ) throws -> AuthorityOwnershipObservation {
    reconcileCalls += 1
    guard observation.state == .recovering,
      managedTunnel == .disconnected || managedTunnel == .invalid
    else {
      throw AuthorityDomainError(code: .cleanupUnproven)
    }
    observation = AuthorityOwnershipObservation(state: .off, lease: nil)
    leaseEnded = true
    return observation
  }

  /// The stop deadline passed before the owner attested Stopped.
  func quarantine() {
    observation = AuthorityOwnershipObservation(state: .quarantined, lease: nil)
  }

  /// The Authority recovers in memory once the quarantined owner ended: it holds
  /// no lease, and its replay cursor names `context`, which reconciling Off
  /// keeps.
  /// The Authority prepared a start of `descriptor`'s generation, which moves
  /// the replay cursor there and holds a lease that has not ended. Tests set
  /// the lease the Authority reports themselves. The Authority refuses to
  /// prepare a generation behind its cursor, so a test that does has a setup
  /// production cannot reach.
  func prepared(_ descriptor: ConfigurationDescriptor) {
    let prepared = FakeReplayCursor(descriptor)
    if let cursor, cursor.installationID == prepared.installationID,
      (prepared.epoch, prepared.generation) < (cursor.epoch, cursor.generation)
    {
      Issue.record("a prepare moved the replay cursor backwards, which the Authority refuses")
    }
    cursor = prepared
    leaseEnded = false
  }

  func recoverFromEndedOwner(of context: EngineCommandContext) {
    observation = AuthorityOwnershipObservation(state: .recovering, lease: nil)
    cursor = FakeReplayCursor(context)
  }

  /// The Authority lost its durable store, as a removed and reinstalled one
  /// does: it is Off and holds no record of any generation.
  func loseStore() {
    observation = AuthorityOwnershipObservation(state: .off, lease: nil)
    cursor = nil
    leaseEnded = true
  }

  /// A later start, prepared from a proven Off, moved the replay cursor to
  /// `cursor`; the Authority now holds `lease` in `state`.
  func passGeneration(
    to cursor: EngineCommandContext, state: AuthorityState,
    lease: AuthorityLeaseAgreement? = nil
  ) {
    self.cursor = FakeReplayCursor(cursor)
    observation = AuthorityOwnershipObservation(state: state, lease: lease)
    leaseEnded = true
  }

  /// As the production inspector reads a cursor: past the generation, or of
  /// another installation.
  private func cursorPasses(
    installationID: UUID, epoch: UInt64, generation: UInt64
  ) -> Bool {
    guard let cursor else { return false }
    return cursor.installationID != installationID
      || (cursor.epoch, cursor.generation) > (epoch, generation)
  }

  func recoverStoppingLease() -> NativeRecoveredStop? {
    recoverCalls += 1
    return observation.state == .stopping ? recoveredStop : nil
  }

  func cancelPreparedStart(for descriptor: ConfigurationDescriptor) -> Bool {
    cancelPreparedCalls += 1
    cleanupEvents?.append("cancel-prepared")
    // A cursor past the start shows its preparation ended; Recovering holds no
    // preparation; Off still needs the Host's proof.
    if cursorPasses(
      installationID: descriptor.installationID, epoch: descriptor.epoch,
      generation: descriptor.generation)
    {
      return true
    }
    if observation.state == .recovering { return true }
    if cancelPreparedResult {
      observation = AuthorityOwnershipObservation(state: .off, lease: nil)
    }
    return cancelPreparedResult
  }

  func beginStop(
    for descriptor: ConfigurationDescriptor
  ) throws -> NativeAuthorityStopContext {
    beginCalls += 1
    cleanupEvents?.append("begin-stop")
    if observation.state == .recovering {
      throw AuthorityDomainError(code: .globalAuthorityRecovering)
    }
    // As the production inspector: a quarantined Authority, or one whose lease
    // ended, holds no lease to order.
    if observation.state == .quarantined || leaseEnded {
      throw AuthorityDomainError(code: .staleOperation)
    }
    if remainingBeginFailures > 0 {
      remainingBeginFailures -= 1
      throw NativeBridgeExecutionError.failure(
        .unavailable,
        "Injected Authority begin-stop failure.")
    }
    if let stopContext { return stopContext }
    let mode = descriptor.slot.authorityMode
    let operation = try OperationContext(
      operationID: AuthorityIdentifier(UUID()),
      root: RootContext(
        installationID: AuthorityIdentifier(descriptor.installationID),
        epoch: descriptor.epoch,
        generation: descriptor.generation),
      mode: mode,
      configSHA256: descriptor.sha256,
      identitySHA256: descriptor.identitySHA256,
      ownerUID: 501,
      authorityRevision: 1)
    let context = NativeAuthorityStopContext(
      operation: operation,
      leaseID: AuthorityIdentifier(UUID()))
    stopContext = context
    return context
  }

  func completeStop(_ context: NativeAuthorityStopContext) throws {
    completeCalls += 1
    cleanupEvents?.append("complete-stop")
    if observation.state == .recovering {
      throw AuthorityDomainError(code: .globalAuthorityRecovering)
    }
    // A quarantined Authority, or one a later start passed, holds no stop to
    // complete.
    let root = context.operation.root
    if observation.state == .quarantined
      || cursorPasses(
        installationID: root.installationID.rawValue, epoch: root.epoch,
        generation: root.generation)
    {
      throw AuthorityDomainError(code: .cleanupUnproven)
    }
    if let completeError { throw completeError }
    if remainingCompleteFailures > 0 {
      remainingCompleteFailures -= 1
      if completeFailureCommits {
        observation = AuthorityOwnershipObservation(state: .off, lease: nil)
        leaseEnded = true
        cursor = FakeReplayCursor(context.operation.root)
      }
      throw NativeBridgeExecutionError.failure(
        .unavailable,
        "Injected Authority complete-stop failure.")
    }
    observation = AuthorityOwnershipObservation(state: .off, lease: nil)
    leaseEnded = true
    cursor = FakeReplayCursor(context.operation.root)
  }

  /// As the production inspector reads one snapshot.
  func stopResolution(_ context: EngineCommandContext) throws -> NativeStopResolution {
    if let stopResolutionFailure {
      self.stopResolutionFailure = nil
      throw stopResolutionFailure
    }
    let leaseOfStop = observation.lease.map {
      $0.installationID == context.installationID && $0.epoch == context.configEpoch
        && $0.generation == context.generation
    }
    if cursorPasses(
      installationID: context.installationID, epoch: context.configEpoch,
      generation: context.generation), leaseOfStop != true
    {
      return .superseded
    }
    return observation.state == .off && observation.lease == nil
      && cursor == FakeReplayCursor(context) ? .completed : .unresolved
  }

  /// The next stop-resolution check fails, as an unreachable Authority does.
  func failNextStopResolution(with error: AuthorityDomainError) {
    stopResolutionFailure = error
  }

  func counters() -> (begin: Int, complete: Int) {
    (beginCalls, completeCalls)
  }

  func reconcileCount() -> Int { reconcileCalls }
  func recoverCount() -> Int { recoverCalls }
  func cancelPreparedCount() -> Int { cancelPreparedCalls }
  func currentState() -> AuthorityState { observation.state }
}

private final class StartCredentialVault: NativeCredentialVaulting, @unchecked Sendable {
  private let lock = NSLock()
  private var resolutions = 0
  var resolutionCount: Int { lock.withLock { resolutions } }
  private let material: CredentialMaterial
  init(material: CredentialMaterial = .empty) { self.material = material }
  func provision(
    audience: CredentialAudience,
    requiredReferences: [CredentialReference],
    material: CredentialMaterial
  ) throws -> CredentialVaultReceipt {
    throw CredentialVaultError.missingVault
  }
  func presence(
    audience: CredentialAudience,
    of references: [CredentialReference]
  ) throws -> [CredentialPresence] { [] }
  func resolve(
    audience: CredentialAudience,
    slots: [CredentialSlot]
  ) throws -> CredentialMaterial {
    lock.withLock { resolutions += 1 }
    let expected = Set(slots.map { $0.reference.id })
    guard expected == Set(material.entries.map { $0.reference.id }) else {
      throw CredentialVaultError.missingVault
    }
    return material
  }
  func previewGarbageCollection(
    _ request: CredentialGarbageCollectionRequest
  ) throws -> CredentialGarbageCollectionPreview { throw CredentialVaultError.missingVault }
  func commitGarbageCollection(
    _ request: CredentialGarbageCollectionCommitRequest
  ) throws -> CredentialGarbageCollectionReceipt { throw CredentialVaultError.missingVault }
}

// MARK: - Builders

private func sha256(_ data: Data) throws -> CFWSharedProtocol.SHA256Digest {
  try CFWSharedProtocol.SHA256Digest(
    hex: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
}

private struct IdentityDocument: Encodable {
  let configurationSHA256: String
  let credentialAudience: CredentialAudience
  let credentialSlots: [CredentialSlot]
  let mode: String
  let networkOptions: TunnelNetworkOptions?
  let schemaVersion: UInt16

  private enum CodingKeys: String, CodingKey {
    case configurationSHA256 = "configuration_sha256"
    case credentialAudience = "credential_audience"
    case credentialSlots = "credential_slots"
    case mode
    case networkOptions = "network_options"
    case schemaVersion = "schema_version"
  }

  func encode(to encoder: Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(configurationSHA256, forKey: .configurationSHA256)
    try container.encode(credentialAudience, forKey: .credentialAudience)
    try container.encode(credentialSlots, forKey: .credentialSlots)
    try container.encode(mode, forKey: .mode)
    if let networkOptions {
      try container.encode(networkOptions, forKey: .networkOptions)
    } else {
      try container.encodeNil(forKey: .networkOptions)
    }
    try container.encode(schemaVersion, forKey: .schemaVersion)
  }
}

private func startRequest(
  tunnelOptions: TunnelNetworkOptions?,
  mode: NativeStartMode? = nil,
  generation: UInt64 = 7,
  credentialSlots: [CredentialSlot] = [],
  configuration: Data? = nil
) throws -> EngineStartRequest {
  let mode =
    mode
    ?? (tunnelOptions == nil
      ? .systemProxy : (tunnelOptions?.systemProxyPort == nil ? .tunnel : .tunnelSystemProxy))
  let configuration =
    configuration
    ?? Data(
      (mode == .localProxy
        ? #"{"inbounds":[{"type":"mixed","tag":"cfw-system-proxy","listen":"127.0.0.1","listen_port":7891}],"outbounds":[{"tag":"direct","type":"direct"}],"route":{"final":"direct"}}"#
        : #"{"outbounds":[{"tag":"direct","type":"direct"}],"route":{"final":"direct"}}"#).utf8)
  let context = try EngineCommandContext(
    installationID: #require(UUID(uuidString: "11111111-1111-4111-8111-111111111111")),
    configEpoch: 2,
    generation: generation)
  let contentDigest = try sha256(configuration)
  let audience = CredentialAudience(
    profileID: try #require(UUID(uuidString: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")),
    profileDigest: try CFWSharedProtocol.SHA256Digest(hex: String(repeating: "ab", count: 32)))
  let identity = IdentityDocument(
    configurationSHA256: contentDigest.hex,
    credentialAudience: audience,
    credentialSlots: credentialSlots,
    mode: mode == .localProxy ? "local_proxy" : (mode == .systemProxy ? "system_proxy" : "tunnel"),
    networkOptions: tunnelOptions,
    schemaVersion: NativeProtocolConstants.schemaVersion)
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  return try EngineStartRequest(
    mode: mode,
    context: context,
    credentialAudience: audience,
    configJSON: String(decoding: configuration, as: UTF8.self),
    configContentDigest: contentDigest,
    configDigest: try sha256(encoder.encode(identity)),
    credentialSlots: credentialSlots,
    tunnelOptions: tunnelOptions)
}

/// The request's installation and epoch at `generation`.
private func context(
  _ request: EngineStartRequest, generation: UInt64
) throws -> EngineCommandContext {
  try EngineCommandContext(
    installationID: request.context.installationID,
    configEpoch: request.context.configEpoch, generation: generation)
}

private func agreement(
  for descriptor: ConfigurationDescriptor,
  mode: AuthorityMode,
  generation: UInt64? = nil,
  leaseState: AuthorityLeaseState = .active
) -> AuthorityLeaseAgreement {
  AuthorityLeaseAgreement(
    installationID: descriptor.installationID,
    epoch: descriptor.epoch,
    generation: generation ?? descriptor.generation,
    ownerUID: 501,
    mode: mode,
    configSHA256: descriptor.sha256,
    identitySHA256: descriptor.identitySHA256,
    leaseState: leaseState)
}

private func recoveredStop(
  for descriptor: ConfigurationDescriptor,
  ownerUID: UInt32 = 501
) throws -> NativeRecoveredStop {
  let mode = descriptor.slot.authorityMode
  let operation = try OperationContext(
    operationID: AuthorityIdentifier(UUID()),
    root: RootContext(
      installationID: AuthorityIdentifier(descriptor.installationID),
      epoch: descriptor.epoch,
      generation: descriptor.generation),
    mode: mode,
    configSHA256: descriptor.sha256,
    identitySHA256: descriptor.identitySHA256,
    ownerUID: ownerUID,
    authorityRevision: 1)
  return try NativeRecoveredStop(
    operation: operation,
    leaseID: AuthorityIdentifier(UUID()))
}

private func makeCoordinator(
  proxy: any ProxyAgentTransporting,
  tunnel: any TunnelHostBridging,
  observation: AuthorityOwnershipObservation,
  systemProxyPreparer: any SystemProxyStartPreparing = UnusedSystemProxyStartPreparer(),
  engineLease: (any NativeEngineLeaseInspecting)? = nil,
  credentialVault: any NativeCredentialVaulting = StartCredentialVault(),
  serviceBuildObserver: any CurrentAppServiceBuildObserving = FixedCurrentServiceBuildObserver(),
  serviceMaintainer: any CurrentAppServiceMaintaining = CurrentAppServiceMaintainer(),
  serviceRuntimeObserver: any CurrentAppServiceRuntimeObserving =
    ServiceUpgradeAbsentRuntimeObserver(),
  systemProxySwitchObserver: any CurrentSystemProxySwitchObserving =
    ServiceUpgradeDisabledProxyObserver(),
  armTunnelReadinessDeadline: (@Sendable (Duration) -> NativeReadinessDeadline)? = nil
) -> NativeBridgeCoordinator {
  let engineLease = engineLease ?? FixedEngineLease(observation: observation)
  let systemProxyPreparer: any SystemProxyStartPreparing =
    (engineLease as? RecordingEngineLease).map {
      CursorAdvancingSystemProxyStartPreparer(preparer: systemProxyPreparer, lease: $0)
    } ?? systemProxyPreparer
  guard let armTunnelReadinessDeadline else {
    return NativeBridgeCoordinator(
      proxy: proxy,
      systemProxyPreparer: systemProxyPreparer,
      tunnel: tunnel,
      engineLease: engineLease,
      credentialVault: credentialVault,
      hostOperationLease: AvailableNativeHostOperationLease(),
      serviceMaintainer: serviceMaintainer,
      serviceRuntimeObserver: serviceRuntimeObserver,
      systemProxySwitchObserver: systemProxySwitchObserver,
      serviceBuildObserver: serviceBuildObserver)
  }
  return NativeBridgeCoordinator(
    proxy: proxy,
    systemProxyPreparer: systemProxyPreparer,
    tunnel: tunnel,
    engineLease: engineLease,
    credentialVault: credentialVault,
    hostOperationLease: AvailableNativeHostOperationLease(),
    serviceMaintainer: serviceMaintainer,
    serviceRuntimeObserver: serviceRuntimeObserver,
    systemProxySwitchObserver: systemProxySwitchObserver,
    serviceBuildObserver: serviceBuildObserver,
    armTunnelReadinessDeadline: armTunnelReadinessDeadline)
}

/// Arms readiness deadlines whose clock reaches the end after a fixed number of
/// checks and records the length each wait asked for.
private final class RecordedReadinessDeadlines: @unchecked Sendable {
  private let lock = NSLock()
  private var requested: [Duration] = []
  private var checks = 0
  private let checksBeforePassing: Int

  init(checksBeforePassing: Int) {
    self.checksBeforePassing = checksBeforePassing
  }

  var arm: @Sendable (Duration) -> NativeReadinessDeadline {
    { length in
      self.lock.withLock { self.requested.append(length) }
      let start = SuspendingClock.now
      let end = start.advanced(by: length)
      return NativeReadinessDeadline(end: end) {
        self.lock.withLock {
          self.checks += 1
          return self.checks > self.checksBeforePassing ? end : start
        }
      }
    }
  }

  var lengths: [Duration] { lock.withLock { requested } }

  var checkCount: Int { lock.withLock { checks } }
}

/// A readiness clock the test moves by hand.
private final class ManualSuspendingClock: @unchecked Sendable {
  private let lock = NSLock()
  private var instant: SuspendingClock.Instant

  init(_ instant: SuspendingClock.Instant) { self.instant = instant }

  var now: SuspendingClock.Instant {
    get { lock.withLock { instant } }
    set { lock.withLock { instant = newValue } }
  }
}

/// Executes a command that is expected to fail closed and returns the stable typed
/// failure code, or records an issue if the command unexpectedly succeeded.
private func failureCode(
  _ coordinator: NativeBridgeCoordinator,
  _ command: NativeBridgeCommand
) async -> NativeBridgeErrorCode? {
  await failure(coordinator, command)?.code
}

/// A failed start's cleanup receipt is one-use. The preparation the failed
/// start had left the Authority's cursor at its generation, so a stop repeated
/// after the receipt is spent proves that generation Off again through the
/// Authority, instead of using the receipt.
private func expectRepeatedStopProvesOffAgain(
  _ coordinator: NativeBridgeCoordinator,
  _ stop: NativeBridgeCommand,
  lease: RecordingEngineLease
) async throws {
  let recoveries = await lease.recoverCount()
  guard case .acknowledged = try await coordinator.execute(stop) else {
    Issue.record("a repeated stop of a generation proven Off was not acknowledged")
    return
  }
  #expect(await lease.recoverCount() == recoveries + 1)
}

/// The Host's own failure, with the message the bridge response replaces by
/// its code's stable message.
private func failure(
  _ coordinator: NativeBridgeCoordinator,
  _ command: NativeBridgeCommand
) async -> (code: NativeBridgeErrorCode, message: String)? {
  do {
    _ = try await coordinator.execute(command)
    Issue.record("expected a fail-closed error but the command succeeded")
    return nil
  } catch let error as NativeBridgeExecutionError {
    switch error {
    case .failure(let code, let message): return (code, message)
    }
  } catch {
    Issue.record("expected a typed NativeBridgeExecutionError, got \(error)")
    return nil
  }
}

// MARK: - Tests

@Suite(.serialized)
struct NativeBridgeStartCommandIntegrationTests {
  @Test(arguments: [0, 1])
  func failedProxyPreparationAcknowledgesOnlyItsExactProvenOffAttempt(
    observationFailures: Int
  ) async throws {
    let request = try startRequest(tunnelOptions: nil, mode: .localProxy)
    let descriptor = try request.descriptor(slot: .localProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let off = AuthorityOwnershipObservation(state: .off, lease: nil)
    let lease = RecordingEngineLease(observation: off, ownershipFailures: observationFailures)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: off,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(failPreparation: true),
      engineLease: lease)
    #expect(
      await failureCode(coordinator, .startLocalProxy(request))
        == (observationFailures == 0 ? .invalidMessage : .cleanupUnproven))
    let stale = try EngineCommandContext(
      installationID: request.context.installationID, configEpoch: request.context.configEpoch,
      generation: request.context.generation + 1)
    #expect(await failureCode(coordinator, .stopLocalProxy(stale)) == .identityRejected)
    _ = try await coordinator.execute(.stopLocalProxy(request.context))
    #expect((await proxy.counters()).start == 0)
    #expect((await proxy.counters()).stop == 0)
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("Failed preparation did not reach the proven Off state")
      return
    }
  }

  @Test func failedTunnelOwnerUsesTheSameExactExplicitStopBarrier() async throws {
    let request = try startRequest(tunnelOptions: TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      failedStartSnapshot: EngineFailure(
        code: "runtime-failed", message: "Runtime exited.", isRetryable: false))
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .tunnel))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel, observation: ownership, engineLease: lease)
    _ = try await coordinator.execute(.startTunnel(request))
    await tunnel.simulateRuntimeFailure()
    #expect(await failureCode(coordinator, .queryStatus) == .unavailable)
    _ = try await coordinator.execute(.stopTunnel(request.context))
    #expect((await tunnel.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 1))
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("Failed Tunnel cleanup did not reach proven Off")
      return
    }
  }

  @Test(arguments: [NativeStartMode.localProxy, .systemProxy])
  func failedProxyWithoutAnExactDescriptorCannotBeStoppedByGuessing(mode: NativeStartMode)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil, mode: mode)
    let descriptor = try request.descriptor(slot: mode.slot)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: mode.slot.authorityMode))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(
      mode == .localProxy ? .startLocalProxy(request) : .startSystemProxy(request))
    await proxy.simulateRuntimeFailure(omittingDescriptor: true)
    #expect(
      await failureCode(
        coordinator,
        mode == .localProxy ? .stopLocalProxy(request.context) : .stopSystemProxy(request.context))
        == .unavailable)
    #expect((await proxy.counters()).stop == 0)
    #expect(await lease.counters() == (begin: 0, complete: 0))
  }

  @Test(arguments: [NativeStartMode.localProxy, .systemProxy])
  func failedProxyOwnerCanStopExactlyWithoutEverBeingReportedActive(mode: NativeStartMode)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil, mode: mode)
    let descriptor = try request.descriptor(slot: mode.slot)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: mode.slot.authorityMode))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel, observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(
      mode == .localProxy ? .startLocalProxy(request) : .startSystemProxy(request))
    await proxy.simulateRuntimeFailure()
    #expect(await failureCode(coordinator, .queryStatus) == .unavailable)
    let stale = try EngineCommandContext(
      installationID: request.context.installationID, configEpoch: request.context.configEpoch,
      generation: request.context.generation + 1)
    #expect(
      await failureCode(
        coordinator, mode == .localProxy ? .stopLocalProxy(stale) : .stopSystemProxy(stale))
        == .identityRejected)
    #expect((await proxy.counters()).stop == 0)
    #expect(await lease.counters() == (begin: 0, complete: 0))
    _ = try await coordinator.execute(
      mode == .localProxy ? .stopLocalProxy(request.context) : .stopSystemProxy(request.context))
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 1))
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("Failed owner cleanup did not reach the proven Off barrier")
      return
    }
  }

  @Test func localProxyStartAndStatusRemainDistinctWithoutNetworkAuthorization() async throws {
    let request = try startRequest(tunnelOptions: nil, mode: .localProxy)
    let descriptor = try request.descriptor(slot: .localProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let preparer = RecordingSystemProxyStartPreparer()
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .localProxy))
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel, observation: ownership, systemProxyPreparer: preparer)
    guard case .runtime(let runtime) = try await coordinator.execute(.startLocalProxy(request))
    else {
      Issue.record("Local Proxy did not return its runtime")
      return
    }
    #expect(runtime.owner == .proxyAgent)
    #expect(runtime.configDigest == request.configDigest.hex)
    guard case .status(.localProxy(let observed)) = try await coordinator.execute(.queryStatus)
    else {
      Issue.record("Local Proxy was projected as another mode")
      return
    }
    #expect(observed == runtime)
    #expect(await proxy.authorizationCalls == 0)
    #expect((await tunnel.counters()).install == 0)
    #expect((await tunnel.counters()).start == 0)
    #expect(await preparer.counters() == (prepare: 1, cancel: 0))
    #expect(await proxy.authorizedContexts().first?.operation.mode == .localProxy)
    let systemRequest = try startRequest(
      tunnelOptions: nil, configuration: Data(request.configJSON.utf8))
    #expect(systemRequest.configContentDigest == request.configContentDigest)
    #expect(systemRequest.credentialAudience == request.credentialAudience)
    #expect(systemRequest.configDigest != request.configDigest)
  }

  @Test func localAndSystemProxyEntryPointsRejectEachOthersRequestsBeforeMutation() async throws {
    let local = try startRequest(tunnelOptions: nil, mode: .localProxy)
    let system = try startRequest(tunnelOptions: nil)
    let descriptor = try local.descriptor(slot: .localProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let preparer = RecordingSystemProxyStartPreparer()
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      systemProxyPreparer: preparer)
    #expect(await failureCode(coordinator, .startSystemProxy(local)) == .configurationRejected)
    #expect(await failureCode(coordinator, .startLocalProxy(system)) == .configurationRejected)
    #expect((await proxy.counters()).ensure == 0)
    #expect((await proxy.counters()).start == 0)
    #expect(await preparer.counters() == (prepare: 0, cancel: 0))
    #expect((await tunnel.counters()).install == 0)
  }

  @Test func localProxyStopRejectsWrongModeAndRetriesOnlyUnprovenAuthorityCompletion() async throws
  {
    let request = try startRequest(tunnelOptions: nil, mode: .localProxy)
    let descriptor = try request.descriptor(slot: .localProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .localProxy))
    let lease = RecordingEngineLease(observation: ownership, completeFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel, observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startLocalProxy(request))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) != nil)
    #expect((await proxy.counters()).stop == 0)
    #expect(await lease.counters() == (begin: 0, complete: 0))
    #expect(await failureCode(coordinator, .stopLocalProxy(request.context)) == .unavailable)
    #expect((await proxy.counters()).stop == 1)
    _ = try await coordinator.execute(.stopLocalProxy(request.context))
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 2))
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("Local Proxy stop did not reach proven Off")
      return
    }
  }

  @Test func localProxyWireRequiresExplicitModeAndBindsModeToTheEntryPoint() throws {
    let request = try startRequest(tunnelOptions: nil, mode: .localProxy)
    let original = NativeRequestEnvelope(command: .startLocalProxy(request))
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let data = try encoder.encode(original)
    #expect(try NativeBridgeProtocolCodec.decodeRequest(data) == original)
    let text = String(decoding: data, as: UTF8.self)
    for changed in [
      text.replacingOccurrences(of: "\"mode\":\"local_proxy\",", with: ""),
      text.replacingOccurrences(of: "\"mode\":\"local_proxy\"", with: "\"mode\":\"system_proxy\""),
      text.replacingOccurrences(of: "start_local_proxy", with: "start_system_proxy"),
    ] {
      #expect(changed != text)
      #expect(throws: (any Error).self) {
        try NativeBridgeProtocolCodec.decodeRequest(Data(changed.utf8))
      }
    }
    #expect(throws: NativeBridgeProtocolError.invalidCommand) {
      try request.descriptor(slot: .systemProxy)
    }
    #expect(!NativeStartMode.localProxy.admits(try TunnelNetworkOptions(ipv6Enabled: false)))
    #expect(!NativeStartMode.tunnelSystemProxy.admits(try TunnelNetworkOptions(ipv6Enabled: false)))
  }

  @Test func localProxyRejectsConfigurationThatCouldChangeSystemNetworking() throws {
    let request = try startRequest(tunnelOptions: nil, mode: .localProxy)
    for changed in [
      request.configJSON.replacingOccurrences(
        of: "\"listen\":\"127.0.0.1\"", with: "\"listen\":\"0.0.0.0\""),
      request.configJSON.replacingOccurrences(of: "\"type\":\"mixed\"", with: "\"type\":\"tun\""),
      request.configJSON.replacingOccurrences(
        of: "\"type\":\"mixed\"", with: "\"type\":\"mixed\",\"set_system_proxy\":true"),
      request.configJSON.replacingOccurrences(
        of: "\"inbounds\":[", with: "\"inbounds\":[{\"type\":\"tun\"},"),
    ] {
      #expect(throws: NativeBridgeProtocolError.invalidConfiguration) {
        try startRequest(tunnelOptions: nil, mode: .localProxy, configuration: Data(changed.utf8))
      }
    }
  }

  @Test func tunnelConsentDoesNotReadCredentialsOrStartTheOwner() async throws {
    let reference = CredentialReference(id: UUID(), kind: .trojanPassword)
    let slot = try CredentialSlot(
      reference: reference, target: .trojanPassword,
      outboundIndex: 0, jsonPointer: "/outbounds/0/password")
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true),
      credentialSlots: [slot],
      configuration: Data(#"{"outbounds":[{"type":"trojan","password":""}]}"#.utf8))
    let descriptor = try request.descriptor(slot: .tunnel)
    var material = try CredentialMaterial(entries: [
      CredentialMaterialEntry(reference: reference, secret: Data("test-secret".utf8))
    ])
    defer { material.erase() }
    let vault = StartCredentialVault(material: material)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor, blocksAuthorization: true)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil), credentialVault: vault,
      serviceMaintainer: ServiceUpgradeFixture())
    let command = NativeBridgeCommand.authorizeTunnelConfiguration(request)
    let wire = try JSONEncoder().encode(NativeRequestEnvelope(command: command))
    let decoded = try NativeBridgeProtocolCodec.decodeRequest(wire)
    #expect(decoded.command == command)
    let result = try await whileNativeFixtureBlocked(
      at: tunnel.authorizationHandshake,
      operation: { try await coordinator.execute(decoded.command) },
      body: {
        #expect(vault.resolutionCount == 0)
        #expect(await tunnel.counters().start == 0)
        #expect(await failureCode(coordinator, .startTunnel(request)) == .busy)
        #expect(vault.resolutionCount == 0)
      })
    guard case .acknowledged = result else {
      Issue.record("VPN consent did not complete")
      return
    }
    #expect(await tunnel.authorizationCalls == 1)
    #expect(await tunnel.counters().start == 0)
    #expect(vault.resolutionCount == 0)
  }

  @Test func tunnelConsentCannotMutateAnActiveAuthorityOwner() async throws {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .active, lease: agreement(for: descriptor, mode: .tunnel)))
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil), engineLease: lease)
    #expect(await failureCode(coordinator, .authorizeTunnelConfiguration(request)) == .busy)
    #expect(await tunnel.authorizationCalls == 0)
    #expect(await lease.cancelPreparedCount() == 0)
    #expect(await coordinator.pendingStartCleanup == nil)
  }

  @Test func deniedTunnelConsentPreservesItsErrorAndDoesNotResolveCredentials() async throws {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let error = AppleNetworkError.preferenceSaveFailed(
      NetworkExtensionOperationFailure(
        domain: NSPOSIXErrorDomain, code: Int(POSIXErrorCode.EPERM.rawValue),
        diagnostic: "consent denied"))
    let tunnel = StartableTunnelHost(descriptor: descriptor, authorizationError: error)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))
    let vault = StartCredentialVault()
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease, credentialVault: vault)
    #expect(
      await failureCode(coordinator, .authorizeTunnelConfiguration(request)) == .permissionDenied)
    #expect(await tunnel.counters().start == 0)
    #expect(vault.resolutionCount == 0)
    #expect(await coordinator.pendingStartCleanup == nil)
  }

  @Test func directIPv4HostRouteParticipatesInTheNativeConfigurationIdentity() throws {
    let ordinary = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true)
    )
    let excluded = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(
        ipv6Enabled: true,
        directIPv4Hosts: [TunnelNetworkOptions.releasePacketTransportIPv4]
      )
    )

    #expect(ordinary.configJSON == excluded.configJSON)
    #expect(ordinary.configContentDigest == excluded.configContentDigest)
    #expect(ordinary.configDigest != excluded.configDigest)
    #expect(excluded.tunnelOptions?.directIPv4Hosts == ["35.194.216.98"])
  }

  @Test func preferenceNSErrorMappingPreservesProvenanceAndIgnoresDiagnosticPolicy() {
    #expect(
      NativeBridgeCoordinator.map(AppleNetworkError.preferenceMutationUncertain)
        .responseFailure.code == .busy)
    #expect(
      NativeBridgeCoordinator.map(
        AppleNetworkError.preferenceMutationJournalUnavailable("injected")
      ).responseFailure.code == .cleanupUnproven)
    let permission = NetworkExtensionOperationFailure(
      domain: NSPOSIXErrorDomain,
      code: Int(POSIXErrorCode.EPERM.rawValue),
      diagnostic: "operation not permitted"
    )
    let permissionFailure = NativeBridgeCoordinator.map(
      AppleNetworkError.preferenceSaveFailed(permission)
    )
    let permissionCode: NativeBridgeErrorCode
    let permissionMessage: String
    switch permissionFailure {
    case .failure(let code, let message):
      permissionCode = code
      permissionMessage = message
    }
    #expect(permissionCode == .permissionDenied)
    #expect(permissionMessage.contains("preference save failed"))
    #expect(!permissionMessage.contains("(operation)"))
    #expect(permissionMessage.contains("\(permission.domain):\(permission.code)"))

    let readWrite = NetworkExtensionOperationFailure(
      domain: NEVPNErrorDomain,
      code: NEVPNError.configurationReadWriteFailed.rawValue,
      diagnostic: "permission denied text must not change classification"
    )
    let readWriteFailure = NativeBridgeCoordinator.map(
      AppleNetworkError.preferenceLoadFailed(readWrite)
    )
    let readWriteCode: NativeBridgeErrorCode
    let readWriteMessage: String
    switch readWriteFailure {
    case .failure(let code, let message):
      readWriteCode = code
      readWriteMessage = message
    }
    #expect(readWriteCode == .unavailable)
    #expect(readWriteMessage.contains("preference load failed"))
    #expect(!readWriteMessage.contains("(operation)"))
    #expect(readWriteMessage.contains("\(readWrite.domain):\(readWrite.code)"))

    let authorizationRequired = NativeBridgeCoordinator.map(
      AppleNetworkError.systemExtensionInstallationFailed(
        domain: OSSystemExtensionErrorDomain,
        code: OSSystemExtensionError.authorizationRequired.rawValue,
        message: "authorization required"
      )
    ).responseFailure
    #expect(authorizationRequired.code == .approvalDenied)
    let unknownSystemExtensionFailure = NativeBridgeCoordinator.map(
      AppleNetworkError.systemExtensionInstallationFailed(
        domain: OSSystemExtensionErrorDomain,
        code: OSSystemExtensionError.unknown.rawValue,
        message: "authorization required text is not policy"
      )
    ).responseFailure
    #expect(unknownSystemExtensionFailure.code == .unavailable)
  }

  @Test func extensionValidationFailureRemainsDistinctAcrossTheBridge() throws {
    let mapped = NativeBridgeCoordinator.map(
      AppleNetworkError.systemExtensionInstallationFailed(
        domain: OSSystemExtensionErrorDomain,
        code: OSSystemExtensionError.validationFailed.rawValue,
        message: "private diagnostic")
    )
    .responseFailure
    #expect(mapped.code == .systemExtensionValidationFailed)
    #expect(mapped.message.contains("extension configuration or signature"))
    let encoded = try JSONEncoder().encode(mapped)
    #expect(!String(decoding: encoded, as: UTF8.self).contains("private diagnostic"))
    #expect(try JSONDecoder().decode(NativeBridgeFailure.self, from: encoded) == mapped)
  }

  @Test func proxyFailureStageIsPreservedWithoutRawDiagnostics() throws {
    let cases: [(String, NativeBridgeErrorCode)] = [
      ("proxy-configuration-failed", .systemProxyConfigurationFailed),
      ("proxy-engine-creation-failed", .systemProxyRuntimeFailed),
      ("proxy-engine-start-failed", .systemProxyRuntimeFailed),
      ("system-proxy-preferences-failed", .systemProxyPreferencesFailed),
      ("proxy-ownership-journal-failed", .systemProxyJournalFailed),
      ("proxy-engine-lease-failed", .systemProxyAuthorityFailed),
    ]
    for (code, expected) in cases {
      let failure = EngineFailure(code: code, message: "private credential", isRetryable: false)
      let mapped = NativeBridgeCoordinator.map(ProxyAgentHostError.agentFailure(failure))
        .responseFailure
      #expect(mapped.code == expected)
      #expect(mapped.message == expected.stableMessage)
      let encoded = try JSONEncoder().encode(mapped)
      #expect(!String(decoding: encoded, as: UTF8.self).contains("private credential"))
      #expect(try JSONDecoder().decode(NativeBridgeFailure.self, from: encoded) == mapped)
    }
  }

  @Test func proxyAuthorityAndCleanupErrorsRetainTheirRecoveryMeaning() throws {
    // Each Authority error the ProxyAgent passes on survives the engine
    // protocol, whose codes admit no underscore, and keeps its meaning.
    for code in AuthorityErrorCode.allCases {
      let sent = EngineFailure(.authority(code), message: "private diagnostic")
      let failure = try #require(
        try ProtocolCodec.decodeResponse(
          ProtocolCodec.encode(ResponseEnvelope(requestID: RequestID(), failure: sent))
        ).failure)
      let mapped = NativeBridgeCoordinator.map(ProxyAgentHostError.agentFailure(failure))
        .responseFailure
      #expect(mapped.code == code.nativeBridgeCode)
      #expect(mapped.message == code.stableMessage)
    }
    // A ProxyAgent whose libbox runtime could not be closed reports it from a
    // failed start (inside its cleanup failure) or from a stop.
    for code in ["proxy-cleanup-failed", "proxy-engine-unclosable"] {
      let cleanup = EngineFailure(
        code: code, message: "private cleanup diagnostic", isRetryable: false)
      let mapped = NativeBridgeCoordinator.map(ProxyAgentHostError.agentFailure(cleanup))
        .responseFailure
      #expect(mapped.code == .cleanupUnproven, "\(code)")
      #expect(mapped.message == NativeBridgeErrorCode.cleanupUnproven.stableMessage)
    }
    let tunnel = NativeBridgeCoordinator.map(
      AppleNetworkError.providerFailure(TunnelStartupFailure.engineUnclosable)
    ).responseFailure
    #expect(tunnel.code == .cleanupUnproven)
    #expect(tunnel.message == NativeBridgeErrorCode.cleanupUnproven.stableMessage)
  }

  @Test func existingProxyFailureRemainsSpecificWithoutEchoingSuppliedDiagnostics() throws {
    let failure = EngineFailure(
      code: "existing-system-proxy", message: "private-source-value", isRetryable: false)
    let mapped = NativeBridgeCoordinator.map(ProxyAgentHostError.agentFailure(failure))
      .responseFailure
    #expect(mapped.code == .existingSystemProxy)
    #expect(mapped.message.contains("Another system proxy is enabled"))
    let wire = try JSONEncoder().encode(mapped)
    #expect(!String(decoding: wire, as: UTF8.self).contains("private-source-value"))
    #expect(try JSONDecoder().decode(NativeBridgeFailure.self, from: wire) == mapped)
  }

  @Test func endpointFailureMappingRequiresAnExactNonRetryableOwnerRole() {
    let mixed = EngineFailure(
      code: "mixed-endpoint-in-use", message: "mixed occupied", isRetryable: false)
    let controller = EngineFailure(
      code: "controller-endpoint-in-use", message: "controller occupied", isRetryable: false)
    let retryableController = EngineFailure(
      code: "controller-endpoint-in-use", message: "invalid retry policy", isRetryable: true)
    let nearMatch = EngineFailure(
      code: "controller-endpoint-in-use-now", message: "near match", isRetryable: false)

    #expect(
      NativeBridgeCoordinator.map(ProxyAgentHostError.agentFailure(mixed))
        .responseFailure.code == .mixedEndpointInUse)
    #expect(
      NativeBridgeCoordinator.map(ProxyAgentHostError.agentFailure(controller))
        .responseFailure.code == .controllerEndpointInUse)
    #expect(
      NativeBridgeCoordinator.map(AppleNetworkError.providerFailure(controller))
        .responseFailure.code == .controllerEndpointInUse)
    #expect(
      NativeBridgeCoordinator.map(AppleNetworkError.providerFailure(mixed))
        .responseFailure.code == .identityRejected)
    #expect(
      NativeBridgeCoordinator.map(ProxyAgentHostError.agentFailure(retryableController))
        .responseFailure.code == .identityRejected)
    #expect(
      NativeBridgeCoordinator.map(AppleNetworkError.providerFailure(nearMatch))
        .responseFailure.code == .internal)
  }

  @Test func failedStartOffTransactionSurvivesEveryProofBoundaryFailure() async throws {
    for fault in FailedStartRetryFault.allCases {
      let request = try startRequest(tunnelOptions: nil)
      let descriptor = try request.descriptor(slot: .systemProxy)
      let proxy = FailedStartProxyAgent(descriptor: descriptor, fault: fault)
      let lease = RecordingEngineLease(
        observation: AuthorityOwnershipObservation(state: .off, lease: nil),
        ownershipFailures: fault == .globalOffObservation ? 1 : 0)
      let coordinator = makeCoordinator(
        proxy: proxy,
        tunnel: StartableTunnelHost(descriptor: descriptor),
        observation: AuthorityOwnershipObservation(state: .off, lease: nil),
        systemProxyPreparer: RecordingSystemProxyStartPreparer(),
        engineLease: lease)

      #expect(
        await failureCode(coordinator, .startSystemProxy(request)) == .cleanupUnproven,
        "fault \(fault) must retain the exact failed-start transaction")
      #expect(
        await failureCode(coordinator, .startSystemProxy(request)) == .cleanupUnproven,
        "a retained cleanup transaction must block a newer start")

      let wrongContext = try EngineCommandContext(
        installationID: request.context.installationID,
        configEpoch: request.context.configEpoch,
        generation: request.context.generation + 1)
      #expect(
        await failureCode(coordinator, .stopSystemProxy(wrongContext)) == .identityRejected)
      guard
        case .acknowledged =
          try await coordinator.execute(.stopSystemProxy(request.context))
      else {
        Issue.record("exact failed-start cleanup retry was not acknowledged for \(fault)")
        continue
      }
      let counts = await proxy.counters()
      #expect(counts.start == 1)
      #expect(counts.stop == (fault == .ownerStop ? 2 : 1))
      try await expectRepeatedStopProvesOffAgain(
        coordinator, .stopSystemProxy(request.context), lease: lease)
    }
  }

  @Test func failedTunnelStartOffTransactionSurvivesEveryProofBoundaryFailure() async throws {
    let endpointFailure = EngineFailure(
      code: "controller-endpoint-in-use",
      message: "The controller endpoint is already in use.",
      isRetryable: false)
    // Once the Host compensates the failed start's preferences, HostBridge no
    // longer reports that provider, so the Host never stops it and an owner
    // stop cannot fail here; the System Proxy variant covers that fault.
    for fault in FailedStartRetryFault.allCases where fault != .ownerStop {
      let request = try startRequest(
        tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
      let descriptor = try request.descriptor(slot: .tunnel)
      let tunnel = StartableTunnelHost(
        descriptor: descriptor,
        startError: .providerFailure(endpointFailure),
        startPendingPreferenceDescriptor: descriptor,
        failedStartSnapshot: endpointFailure,
        snapshotFailures: fault == .ownerObservation ? 1 : 0)
      let lease = RecordingEngineLease(
        observation: AuthorityOwnershipObservation(
          state: .preparing,
          lease: agreement(
            for: descriptor,
            mode: .tunnel,
            leaseState: .prepared)),
        ownershipFailures: fault == .globalOffObservation ? 1 : 0,
        cancelPreparedResult: true)
      let coordinator = makeCoordinator(
        proxy: StartableProxyAgent(descriptor: descriptor),
        tunnel: tunnel,
        observation: AuthorityOwnershipObservation(state: .off, lease: nil),
        engineLease: lease)

      #expect(
        await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven,
        "fault \(fault) must retain the exact Tunnel failed-start transaction")
      #expect(
        await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven,
        "a retained Tunnel cleanup transaction must block a newer start")
      guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
        Issue.record("exact Tunnel cleanup retry was not acknowledged for \(fault)")
        continue
      }
      let counts = await tunnel.counters()
      #expect(counts.start == 1)
      #expect(counts.stop == 0)
      let cancelPreparedCount = await lease.cancelPreparedCount()
      #expect(cancelPreparedCount == 2)
      try await expectRepeatedStopProvesOffAgain(
        coordinator, .stopTunnel(request.context), lease: lease)
    }
  }

  @Test func asynchronousTicketExpiryIsReportedOnlyAfterExactCleanupAndOff() async throws {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startPendingPreferenceDescriptor: descriptor,
      failedStartSnapshot: TunnelStartupFailure.ticketExpired,
      reportsAsynchronousStartFailure: true)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .preparing,
        lease: agreement(for: descriptor, mode: .tunnel, leaseState: .prepared)),
      cancelPreparedResult: true)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)

    #expect(await failureCode(coordinator, .startTunnel(request)) == .ticketExpired)
    let counts = await tunnel.counters()
    #expect(counts.start == 1)
    // The provider stopped itself. Compensation found it disconnected and
    // restored the preferences, and HostBridge forgot the started
    // configuration, so the snapshot is Off and the Host sends no stop.
    #expect(counts.stop == 0)
    let compensation = await tunnel.compensationCounts()
    #expect(compensation.compensate == 1)
    #expect(compensation.finish == 1)
    #expect(try await tunnel.snapshot() == .off)
    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("exact failed-start cleanup receipt was not acknowledged")
      return
    }
    try await expectRepeatedStopProvesOffAgain(
      coordinator, .stopTunnel(request.context), lease: lease)
  }

  /// A provider whose libbox start timed out had redeemed its ticket, so the
  /// Authority will not cancel the start as a preparation. The Host reports the
  /// timeout only after stopping that exact owner at the Authority and proving
  /// Off.
  @Test func asynchronousEngineStartTimeoutIsReportedOnlyAfterExactOwnerStopAndOff()
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startPendingPreferenceDescriptor: descriptor,
      failedStartSnapshot: TunnelStartupFailure.engineStartTimedOut,
      reportsAsynchronousStartFailure: true)
    // The provider attests Stopped before it reports the timeout, so the
    // Authority is already stopping that exact owner.
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(for: descriptor, mode: .tunnel, leaseState: .stopping)))
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)

    #expect(await failureCode(coordinator, .startTunnel(request)) == .engineStartTimedOut)
    #expect(await lease.cancelPreparedCount() == 1)
    // The preference compensation begins the same stop again to confirm that
    // its identity did not change, and the stop completes once.
    let authority = await lease.counters()
    #expect(authority.begin == 2)
    #expect(authority.complete == 1)
    #expect(await lease.currentState() == .off)
    let compensation = await tunnel.compensationCounts()
    #expect(compensation.compensate == 1)
    #expect(compensation.finish == 1)
    let counts = await tunnel.counters()
    #expect(counts.start == 1)
    // The provider stopped itself. Compensation found it disconnected and
    // restored the preferences, and HostBridge forgot the started
    // configuration, so the snapshot is Off and the Host sends no stop.
    #expect(counts.stop == 0)
    #expect(try await tunnel.snapshot() == .off)
    #expect(
      await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven,
      "the failed-start cleanup receipt blocks a new start until a stop acknowledges it")
    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("exact failed-start cleanup receipt was not acknowledged")
      return
    }
  }

  /// A provider whose libbox runtime could not be closed reports that with the
  /// start's lineage before it ends its process, so the Host stops waiting at
  /// once instead of after the readiness window. The provider never attested
  /// Stopped, so the Authority refuses to complete the rollback: the start
  /// reports cleanup it cannot prove whatever its own failure was, and later
  /// starts stay refused.
  @Test func unclosableTunnelEngineEndsTheReadinessWaitWithUnprovenCleanup() async throws {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startPendingPreferenceDescriptor: descriptor,
      failedStartSnapshot: TunnelStartupFailure.engineUnclosable,
      reportsAsynchronousStartFailure: true)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(for: descriptor, mode: .tunnel, leaseState: .stopping)),
      completeError: AuthorityDomainError(code: .cleanupUnproven))
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)

    let started = ContinuousClock.now
    #expect(await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven)
    #expect(started.duration(to: .now) < EngineStartBudget.tunnelReadiness)
    #expect(await lease.counters().complete == 1)
    #expect(await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven)
    #expect(await tunnel.counters().start == 1)
  }

  /// The failed start's preferences were not restored before the Authority
  /// recovered. Restoring them later needs no Authority order, whether the
  /// stop had been ordered or not: the Authority holds no lease and admits no
  /// start until the Host proves Off.
  @Test(arguments: [false, true])
  func tunnelCleanupRestoresPreferencesOnceTheAuthorityRecovered(stopOrdered: Bool)
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startPendingPreferenceDescriptor: descriptor,
      failedStartSnapshot: TunnelStartupFailure.engineUnclosable,
      reportsAsynchronousStartFailure: true,
      compensationFailures: stopOrdered ? 1 : 0)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(for: descriptor, mode: .tunnel, leaseState: .stopping)),
      beginFailures: stopOrdered ? 0 : 1)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)
    #expect(await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven)
    #expect(await tunnel.compensationCounts().compensate == 0)

    await lease.recoverFromEndedOwner(of: request.context)
    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("the failed start's preferences were not restored once the Authority recovered")
      return
    }
    #expect(await tunnel.compensationCounts() == (compensate: 1, finish: 1))
    #expect(await lease.reconcileCount() == 1)
    #expect(await lease.counters().complete == (stopOrdered ? 1 : 0))
  }

  /// The provider that could not close its runtime ends its process, and the
  /// Authority recovers once it provably ended. The failed start's cleanup then
  /// finishes with the Host's Off proof, and a new start is admitted.
  @Test func unclosableTunnelCleanupFinishesOnceTheAuthorityRecovered() async throws {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startPendingPreferenceDescriptor: descriptor,
      failedStartSnapshot: TunnelStartupFailure.engineUnclosable,
      reportsAsynchronousStartFailure: true)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(for: descriptor, mode: .tunnel, leaseState: .stopping)),
      completeError: AuthorityDomainError(code: .cleanupUnproven))
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)
    #expect(await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven)

    await lease.recoverFromEndedOwner(of: request.context)
    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("the failed start's cleanup did not finish once the Authority recovered")
      return
    }
    #expect(await lease.reconcileCount() == 1)
    #expect(await tunnel.compensationCounts().finish == 1)
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("the recovered tunnel cleanup did not leave proven Off")
      return
    }
  }

  /// The ProxyAgent replies to a timed-out libbox start only after it stopped
  /// and attested Stopped, so the Authority is stopping and refuses to cancel
  /// the start as a preparation. The Host then stops that exact owner at the
  /// Authority and proves Off before it reports the timeout as its own cause.
  @Test func proxyAgentStartTimeoutIsReportedOnlyAfterExactOwnerStopAndOff() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = FailedStartProxyAgent(
      descriptor: descriptor, fault: nil,
      failure: EngineFailure(
        .agent(.engineStartTimedOut),
        message: "System Proxy runtime startup did not finish in time and was interrupted."))
    let preparer = RecordingSystemProxyStartPreparer(
      cancelError: AuthorityDomainError(code: .compensationConflict))
    // The Authority is already stopping that exact owner when the Host reads
    // the reply, which is why it refuses to cancel the start.
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(
          for: descriptor, mode: descriptor.slot.authorityMode, leaseState: .stopping)))
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      systemProxyPreparer: preparer,
      engineLease: lease)

    #expect(await failureCode(coordinator, .startSystemProxy(request)) == .engineStartTimedOut)
    #expect(await preparer.cancelCalls == 1)
    let authority = await lease.counters()
    #expect(authority.begin == 1)
    #expect(authority.complete == 1)
    #expect(await lease.currentState() == .off)
    let counts = await proxy.counters()
    #expect(counts.start == 1)
    #expect(counts.stop == 1)
    #expect(try await proxy.snapshot() == .off)
    #expect(
      await failureCode(coordinator, .startSystemProxy(request)) == .cleanupUnproven,
      "the failed-start cleanup receipt blocks a new start until a stop acknowledges it")
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("exact failed-start cleanup receipt was not acknowledged")
      return
    }
  }

  /// A rollback whose Authority stop could not be ordered still asks the
  /// ProxyAgent to stop. A reply that it has no record of the stop proves
  /// nothing yet, since the lease could still be bound, so the retry asks the
  /// ProxyAgent again once the Authority stops the lease.
  @Test func staleReplyBeforeAuthorityOrderingLeavesTheOwnerToBeAskedAgain() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = FailedStartProxyAgent(
      descriptor: descriptor, fault: nil,
      failure: EngineFailure(
        .agent(.engineStartTimedOut),
        message: "System Proxy runtime startup did not finish in time and was interrupted."),
      sessionlessStops: 1)
    let preparer = RecordingSystemProxyStartPreparer(
      cancelError: AuthorityDomainError(code: .compensationConflict))
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(
          for: descriptor, mode: descriptor.slot.authorityMode, leaseState: .stopping)),
      beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      systemProxyPreparer: preparer,
      engineLease: lease)

    #expect(await failureCode(coordinator, .startSystemProxy(request)) == .cleanupUnproven)
    #expect(await proxy.counters().stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 0))

    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the retried stop did not complete once the Authority stopped the lease")
      return
    }
    #expect(await proxy.counters().stop == 2)
    #expect(await lease.counters() == (begin: 2, complete: 1))
  }

  /// A rollback whose Authority stop could not be ordered stops its owner
  /// locally, with no restore first: the owner's own stop restores its
  /// settings. The stop the user asks for next finds the owner stopped, so it
  /// restores nothing before the Authority orders the stop either.
  @Test func aRollbackThatStoppedItsOwnerLocallyRestoresNothingOnItsRetry() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = FailedStartProxyAgent(
      descriptor: descriptor, fault: nil,
      failure: EngineFailure(
        .agent(.engineStartTimedOut),
        message: "System Proxy runtime startup did not finish in time and was interrupted."))
    let preparer = RecordingSystemProxyStartPreparer(
      cancelError: AuthorityDomainError(code: .compensationConflict))
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(
          for: descriptor, mode: descriptor.slot.authorityMode, leaseState: .stopping)),
      beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      systemProxyPreparer: preparer,
      engineLease: lease)

    #expect(await failureCode(coordinator, .startSystemProxy(request)) == .cleanupUnproven)
    #expect(await proxy.counters().stop == 1)
    #expect(await proxy.restoresBeforeStop == 0)

    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the retried rollback did not complete")
      return
    }
    #expect(await proxy.restoresBeforeStop == 0)
    #expect(await proxy.counters().stop == 1)
    #expect(await lease.counters() == (begin: 2, complete: 1))
  }

  /// The Host's own readiness deadline ends the length it is armed with after
  /// the moment it was armed, on the clock that stops while the Mac sleeps.
  @Test func defaultTunnelReadinessDeadlineEndsAfterItsLength() async throws {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor),
      tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))
    let arm = await coordinator.armTunnelReadinessDeadline
    let before = SuspendingClock.now
    let deadline = arm(EngineStartBudget.tunnelReadiness)
    let after = SuspendingClock.now
    #expect(deadline.end >= before.advanced(by: EngineStartBudget.tunnelReadiness))
    #expect(deadline.end <= after.advanced(by: EngineStartBudget.tunnelReadiness))
    #expect(!deadline.hasPassed())
  }

  @Test func readinessDeadlinePassesExactlyAtItsEnd() {
    let start = SuspendingClock.now
    let clock = ManualSuspendingClock(start)
    let deadline = NativeReadinessDeadline.awake(after: .seconds(20)) { clock.now }
    #expect(deadline.end == start.advanced(by: .seconds(20)))
    #expect(!deadline.hasPassed())
    clock.now = start.advanced(by: .seconds(20) - .nanoseconds(1))
    #expect(!deadline.hasPassed())
    clock.now = start.advanced(by: .seconds(20))
    #expect(deadline.hasPassed())
  }

  /// The Host waits for Packet Tunnel readiness for exactly the readiness budget,
  /// which outlasts the provider's own libbox deadline, and then rolls the start
  /// back as a timeout.
  @Test func tunnelReadinessWaitsTheReadinessBudgetThenRollsBack() async throws {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startPendingPreferenceDescriptor: descriptor,
      staysStarting: true)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .preparing,
        lease: agreement(for: descriptor, mode: .tunnel, leaseState: .prepared)),
      cancelPreparedResult: true)
    let deadlines = RecordedReadinessDeadlines(checksBeforePassing: 2)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease,
      armTunnelReadinessDeadline: deadlines.arm)

    #expect(await failureCode(coordinator, .startTunnel(request)) == .timeout)
    #expect(deadlines.lengths == [EngineStartBudget.tunnelReadiness])
    #expect(deadlines.checkCount == 3, "the readiness wait did not end on its own deadline")
    let compensation = await tunnel.compensationCounts()
    #expect(compensation.compensate == 1)
    #expect(compensation.finish == 1)
    #expect(await tunnel.counters().start == 1)
    #expect(try await tunnel.snapshot() == .off)
  }

  @Test func staleMutationCompletionCannotReleaseANewerMutation() async throws {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor),
      tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))

    let firstMutation = try await coordinator.beginMutation()
    await coordinator.endMutation(firstMutation)
    let secondMutation = try await coordinator.beginMutation()
    await coordinator.endMutation(firstMutation)
    #expect(await coordinator.activeOperation == secondMutation)
    await coordinator.endMutation(secondMutation)
    #expect(await coordinator.activeOperation == nil)
  }

  @Test func installationTimeoutReleasesMutationAndAllowsExactConcurrentRetry()
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = BlockingRetryableInstallationTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceMaintainer: ServiceUpgradeFixture())

    // While the exact OS callback wait is unresolved, a reentrant mutation fails
    // Busy instead of starting a parallel System Extension request or projecting
    // a status through an incomplete mutation boundary.
    let first = try await whileNativeFixtureBlocked(
      at: tunnel.installationHandshake,
      operation: { await failureCode(coordinator, .installTunnel(request.context)) },
      body: {
        #expect(await failureCode(coordinator, .queryStatus) == .busy)
        #expect(await failureCode(coordinator, .installTunnel(request.context)) == .busy)
      })
    #expect(first == .timeout)

    let differentContext = try EngineCommandContext(
      installationID: request.context.installationID,
      configEpoch: request.context.configEpoch,
      generation: request.context.generation + 1)
    #expect(
      await failureCode(coordinator, .installTunnel(differentContext)) == .busy)

    guard
      case .tunnelInstall(.ready) = try await coordinator.execute(
        .installTunnel(request.context))
    else {
      Issue.record("exact-generation installation retry did not complete")
      return
    }
    #expect(await tunnel.installCalls == 2)
  }

  @Test func externalStatusRetainsOperationOwnershipAcrossReentrantOwnerQueries()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      blocksSnapshot: true)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceMaintainer: ServiceUpgradeFixture())

    let result = try await whileNativeFixtureBlocked(
      at: proxy.snapshotHandshake,
      operation: { try await coordinator.execute(.queryStatus) },
      body: {
        #expect(await failureCode(coordinator, .installTunnel(request.context)) == .busy)
      })
    guard case .status(.off) = result else {
      Issue.record("external status did not return Off after its snapshot was released")
      return
    }
  }

  @Test func earlySnapshotReleaseDoesNotStrandExternalStatus() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor, blocksSnapshot: true)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceMaintainer: ServiceUpgradeFixture())
    // Force the ordering that polling cannot exclude: release precedes entry.
    await proxy.releaseSnapshot()
    let completion = NativeFixturePromise<NativeBridgeResult>()
    let status = Task {
      do {
        completion.finish(.success(try await coordinator.execute(.queryStatus)))
      } catch {
        completion.finish(.failure(error))
      }
    }
    do {
      let result = try await completion.wait(deadline: .init(timeout: .seconds(2)))
      guard case .status(.off) = result else {
        Issue.record("early snapshot release did not preserve global Off")
        await status.value
        return
      }
    } catch {
      status.cancel()
      await proxy.releaseSnapshot()
      await status.value
      throw error
    }
    await status.value
    #expect(await coordinator.activeOperation == nil)
  }

  @Test(arguments: NativeFixtureReadinessFailure.allCases)
  fileprivate func preSnapshotReadinessFailureCancelsAndDrainsOwnedQuery(
    failure: NativeFixtureReadinessFailure
  ) async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let admission = NativeFixtureHandshake()
    let proxy = StartableProxyAgent(
      descriptor: descriptor, blocksSnapshot: true, snapshotAdmission: admission)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceMaintainer: ServiceUpgradeFixture())
    let scheduledDeadline = NativeFixturePromise<@Sendable () -> Void>()
    let deadline = CallbackDeadlineScheduler { expire in
      scheduledDeadline.finish(.success(expire))
      // This deadline fires only when the test expires it.
      return {}
    }
    let waiting = Task {
      try await whileNativeFixtureBlocked(
        at: proxy.snapshotHandshake, readinessDeadline: deadline,
        operation: { try await coordinator.execute(.queryStatus) },
        body: {
          Issue.record("failed readiness must not execute the reentrant command path")
        })
    }
    do {
      // Force the query to own the operation but not yet install its snapshot
      // continuation. Unlike a scheduler delay this ordering is deterministic.
      try await admission.waitUntilEntered()
      #expect(await coordinator.activeOperation != nil)
      let expire = try await scheduledDeadline.wait()
      switch failure {
      case .deadline:
        expire()
        expire()  // A duplicate terminal callback must not resume twice.
      case .cancellation:
        waiting.cancel()
      }
      switch await waiting.result {
      case .success:
        Issue.record("failed readiness incorrectly completed the external query")
      case .failure(let error):
        if failure == .deadline {
          #expect(error as? NativeFixtureWaitError == .deadlineExceeded)
        } else {
          #expect(error is CancellationError)
        }
      }
      // These deliberately late signals cannot revive the canceled operation.
      admission.release()
      proxy.snapshotHandshake.release()
      expire()
    } catch {
      waiting.cancel()
      admission.cancel()
      proxy.snapshotHandshake.cancel()
      _ = await waiting.result
      throw error
    }
    #expect(await coordinator.activeOperation == nil)
    #expect(await proxy.counters().snapshot == 1)
    #expect(await tunnel.counters().install == 0)
    let retry = try await coordinator.beginMutation()
    await coordinator.endMutation(retry)
  }

  @Test(arguments: NativeFixtureBlockPoint.allCases)
  fileprivate func failedBlockedAssertionDrainsTheExactCoordinatorOperation(
    point: NativeFixtureBlockPoint
  ) async throws {
    let request = try startRequest(
      tunnelOptions: point == .snapshot ? nil : TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: point == .snapshot ? .systemProxy : .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor, blocksSnapshot: point == .snapshot)
    let tunnel: any TunnelHostBridging
    let handshake: NativeFixtureHandshake
    let command: NativeBridgeCommand
    switch point {
    case .snapshot:
      tunnel = StartableTunnelHost(descriptor: descriptor)
      handshake = proxy.snapshotHandshake
      command = .queryStatus
    case .authorization:
      let host = StartableTunnelHost(descriptor: descriptor, blocksAuthorization: true)
      tunnel = host
      handshake = host.authorizationHandshake
      command = .authorizeTunnelConfiguration(request)
    case .installation:
      let host = BlockingRetryableInstallationTunnelHost(descriptor: descriptor)
      tunnel = host
      handshake = host.installationHandshake
      command = .installTunnel(request.context)
    }
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceMaintainer: ServiceUpgradeFixture())
    await #expect(throws: NativeFixtureWaitError.injectedFailure) {
      _ = try await whileNativeFixtureBlocked(
        at: handshake, operation: { try await coordinator.execute(command) },
        body: {
          #expect(await coordinator.activeOperation != nil)
          #expect(await failureCode(coordinator, .installTunnel(request.context)) == .busy)
          // Model a throwing readiness/body assertion, then require real cleanup.
          throw NativeFixtureWaitError.injectedFailure
        })
    }
    #expect(await coordinator.activeOperation == nil)
    handshake.release()
    handshake.cancel()
    let retry = try await coordinator.beginMutation()
    await coordinator.endMutation(retry)
  }

  @Test func terminalTunnelInstallationFailureRetainsAnExactCancelableReceipt()
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      installResult: .requiresRestart)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))

    #expect(await failureCode(coordinator, .installTunnel(request.context)) == .unavailable)
    let wrongContext = try EngineCommandContext(
      installationID: request.context.installationID,
      configEpoch: request.context.configEpoch,
      generation: request.context.generation + 1)
    #expect(
      await failureCode(coordinator, .cancelTunnelInstall(wrongContext))
        == .identityRejected)
    guard
      case .acknowledged = try await coordinator.execute(
        .cancelTunnelInstall(request.context))
    else {
      Issue.record("exact terminal installation receipt was not acknowledged")
      return
    }
    #expect(await tunnel.cancelInstallCount() == 1)
    #expect(
      await failureCode(coordinator, .cancelTunnelInstall(request.context))
        == .identityRejected)
  }

  @Test func failedTunnelPreparationCancelsExactlyAndTheRustStopReceiptIsOneUse()
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startError: .preferenceSaveFailed(
        NetworkExtensionOperationFailure(
          domain: NEVPNErrorDomain,
          code: NEVPNError.configurationReadWriteFailed.rawValue,
          diagnostic: "injected"
        )
      ))
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .preparing,
        lease: agreement(
          for: descriptor,
          mode: .tunnel,
          leaseState: .prepared)),
      cancelPreparedResult: true)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)

    #expect(await failureCode(coordinator, .startTunnel(request)) == .unavailable)
    #expect(await lease.cancelPreparedCount() == 1)
    #expect((await tunnel.counters()).stop == 0)

    #expect(await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven)
    let wrongContext = try EngineCommandContext(
      installationID: request.context.installationID,
      configEpoch: request.context.configEpoch,
      generation: request.context.generation + 1)
    #expect(await failureCode(coordinator, .stopTunnel(wrongContext)) == .identityRejected)

    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("exact compensated Tunnel stop was not acknowledged")
      return
    }
    try await expectRepeatedStopProvesOffAgain(
      coordinator, .stopTunnel(request.context), lease: lease)
  }

  @Test func firstStatusFailsClosedOnRecoveredPreferenceWriteAheadReceipt()
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let cleanupEvents = NativeCleanupEventLog()
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      pendingPreferenceDescriptor: descriptor,
      cleanupEvents: cleanupEvents)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .preparing,
        lease: agreement(
          for: descriptor,
          mode: .tunnel,
          leaseState: .prepared)),
      cancelPreparedResult: true,
      cleanupEvents: cleanupEvents)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor),
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)

    // A read cannot project either Off or Active around a recovered write-ahead
    // receipt. Recovery belongs to the next serialized mutation boundary.
    #expect(await failureCode(coordinator, .queryStatus) == .cleanupUnproven)
    #expect(await lease.cancelPreparedCount() == 0)
    #expect(await tunnel.compensationCounts() == (compensate: 0, finish: 0))
    #expect(cleanupEvents.events.isEmpty)

    guard
      case .tunnelInstall(.ready) =
        try await coordinator.execute(.installTunnel(request.context))
    else {
      Issue.record("startup preference recovery did not unblock the exact mutation")
      return
    }
    #expect(await lease.cancelPreparedCount() == 2)
    #expect(await tunnel.compensationCounts() == (compensate: 1, finish: 1))
    #expect(await tunnel.pendingPreferenceMutationConfiguration() == nil)
    #expect(
      cleanupEvents.events == [
        "cancel-prepared",
        "cancel-prepared",
        "compensate-preferences",
        "finish-preferences",
      ])
  }

  @Test func everyExternalStatusFailsClosedWhileAPreferenceReceiptRemains()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let tunnelDescriptor = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true)
    ).descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: tunnelDescriptor)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))

    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("initial external status did not reach proven global Off")
      return
    }
    await tunnel.injectPendingPreferenceMutation(tunnelDescriptor)

    #expect(await failureCode(coordinator, .queryStatus) == .cleanupUnproven)
    #expect((await proxy.counters()).snapshot == 1)
  }

  @Test func ownerControlledStartupRecoveryCompletesAuthorityBeforeClearingJournal()
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let cleanupEvents = NativeCleanupEventLog()
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      pendingPreferenceDescriptor: descriptor,
      cleanupEvents: cleanupEvents)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .active,
        lease: agreement(for: descriptor, mode: .tunnel)),
      cancelPreparedResult: false,
      cleanupEvents: cleanupEvents)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor),
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)

    guard
      case .tunnelInstall(.ready) =
        try await coordinator.execute(.installTunnel(request.context))
    else {
      Issue.record("owner-controlled preference recovery did not finish")
      return
    }

    #expect(await lease.cancelPreparedCount() == 1)
    #expect(await lease.counters() == (begin: 2, complete: 1))
    #expect(await lease.currentState() == .off)
    #expect(await tunnel.compensationCounts() == (compensate: 1, finish: 1))
    #expect(await tunnel.pendingPreferenceMutationConfiguration() == nil)
    #expect(
      cleanupEvents.events == [
        "cancel-prepared",
        "begin-stop",
        "begin-stop",
        "compensate-preferences",
        "complete-stop",
        "finish-preferences",
      ])
  }

  @Test func startupRecoveryRetriesAfterLostAuthorityCompletionReplyWithoutRecompensating()
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let cleanupEvents = NativeCleanupEventLog()
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      pendingPreferenceDescriptor: descriptor,
      cleanupEvents: cleanupEvents)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .active,
        lease: agreement(for: descriptor, mode: .tunnel)),
      completeFailures: 1,
      completeFailureCommits: true,
      cancelPreparedResult: false,
      cleanupEvents: cleanupEvents)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor),
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)

    #expect(
      await failureCode(coordinator, .installTunnel(request.context))
        == .unavailable)
    #expect(await tunnel.compensationCounts() == (compensate: 1, finish: 0))
    #expect(await tunnel.pendingPreferenceMutationConfiguration() == descriptor)
    #expect(await lease.currentState() == .off)

    guard
      case .tunnelInstall(.ready) =
        try await coordinator.execute(.installTunnel(request.context))
    else {
      Issue.record("lost Authority completion reply did not remain exactly retryable")
      return
    }
    #expect(await tunnel.compensationCounts() == (compensate: 1, finish: 1))
    #expect(await tunnel.pendingPreferenceMutationConfiguration() == nil)
    #expect(await lease.counters() == (begin: 2, complete: 2))
    #expect(
      cleanupEvents.events == [
        "cancel-prepared",
        "begin-stop",
        "begin-stop",
        "compensate-preferences",
        "complete-stop",
        "complete-stop",
        "finish-preferences",
      ])
  }

  @Test func queryStatusRegistersFreshInstallBeforeProxySnapshotWhenAuthorityIsOff()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      initiallyRegistered: false)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))

    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("fresh-install registration did not reach proven global Off")
      return
    }
    let counters = await proxy.counters()
    #expect(counters.ensure == 1)
    #expect(counters.snapshot == 1)
  }

  @Test func queryStatusRegistrationApprovalDenialPrecedesEveryProxySnapshot()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      registrationError: .registrationRequiresApproval,
      initiallyRegistered: false)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))

    #expect(await failureCode(coordinator, .queryStatus) == .proxyAgentApprovalRequired)
    let counters = await proxy.counters()
    #expect(counters.ensure == 1)
    #expect(counters.snapshot == 0)
  }

  @Test func queryStatusMissingAgentIsTypedUnavailableBeforeProxySnapshot()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      registrationError: .registrationUnavailable,
      initiallyRegistered: false)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))

    #expect(await failureCode(coordinator, .queryStatus) == .unavailable)
    let counters = await proxy.counters()
    #expect(counters.ensure == 1)
    #expect(counters.snapshot == 0)
  }

  @Test func queryStatusCompletesExactPersistedStoppingLeaseAfterHostRestart()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let recovery = try recoveredStop(for: descriptor)
    let stopping = AuthorityOwnershipObservation(
      state: .stopping,
      lease: agreement(
        for: descriptor,
        mode: .systemProxy,
        leaseState: .stopping))
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let lease = RecordingEngineLease(
      observation: stopping,
      recoveredStop: recovery)
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: stopping,
      engineLease: lease)

    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("exact persisted stopping lease did not complete global Off")
      return
    }
    #expect(recovery.commandContext == request.context)
    #expect(await lease.recoverCount() == 1)
    #expect(await lease.counters() == (begin: 0, complete: 1))
  }

  @Test(arguments: [false, true], [ConfigurationSlot.localProxy, .systemProxy, .tunnel])
  func stopAcknowledgesReleasedOwnerWithOrWithoutPriorStatusRead(
    priorStatusRead: Bool, slot: ConfigurationSlot
  )
    async throws
  {
    let request = try startRequest(
      tunnelOptions: slot == .tunnel ? TunnelNetworkOptions(ipv6Enabled: true) : nil,
      mode: slot == .localProxy ? .localProxy : nil)
    let descriptor = try request.descriptor(slot: slot)
    let recovery = try recoveredStop(for: descriptor)
    let stopping = AuthorityOwnershipObservation(
      state: .stopping,
      lease: agreement(for: descriptor, mode: slot.authorityMode, leaseState: .stopping))
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let lease = RecordingEngineLease(observation: stopping, recoveredStop: recovery)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel, observation: stopping, engineLease: lease)
    if priorStatusRead {
      guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
        Issue.record("the exact stopped owner was not reconciled to global Off")
        return
      }
    }
    let command: NativeBridgeCommand =
      switch slot {
      case .localProxy: .stopLocalProxy(request.context)
      case .systemProxy: .stopSystemProxy(request.context)
      case .tunnel: .stopTunnel(request.context)
      }
    guard case .acknowledged = try await coordinator.execute(command) else {
      Issue.record("an already completed native stop was not acknowledged")
      return
    }
    #expect(await lease.currentState() == .off)
    #expect(await proxy.counters().stop == 0)
    #expect(await lease.counters().begin == 0)
  }

  @Test(arguments: [false, true])
  func releasedOwnerStopRejectsWrongContextAndMissingOwnerProof(wrongContext: Bool)
    async throws
  {
    let request = try startRequest(tunnelOptions: TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let stopping = AuthorityOwnershipObservation(
      state: .stopping,
      lease: agreement(for: descriptor, mode: .tunnel, leaseState: .stopping))
    let lease = RecordingEngineLease(
      observation: stopping, recoveredStop: try recoveredStop(for: descriptor),
      completeError: wrongContext ? nil : AuthorityDomainError(code: .cleanupUnproven))
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel, observation: stopping, engineLease: lease)
    let context = try EngineCommandContext(
      installationID: request.context.installationID, configEpoch: request.context.configEpoch,
      generation: request.context.generation + (wrongContext ? 1 : 0))
    #expect(
      await failureCode(coordinator, .stopTunnel(context))
        == (wrongContext ? .identityRejected : .cleanupUnproven))
    #expect(await lease.currentState() == .stopping)
    #expect(await lease.counters().begin == 0)
    #expect(await lease.counters().complete == (wrongContext ? 0 : 1))
    #expect(await tunnel.stopCalls == 0)
  }

  @Test(arguments: [false, true])
  func releasedOwnerStopReconcilesRestartedAuthorityButRejectsAnotherGeneration(wrongContext: Bool)
    async throws
  {
    let request = try startRequest(tunnelOptions: TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let recovering = AuthorityOwnershipObservation(state: .recovering, lease: nil)
    let lease = RecordingEngineLease(observation: recovering, replayContext: request.context)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel, observation: recovering, engineLease: lease)
    let context = try EngineCommandContext(
      installationID: request.context.installationID, configEpoch: request.context.configEpoch,
      generation: request.context.generation + (wrongContext ? 1 : 0))
    if wrongContext {
      #expect(await failureCode(coordinator, .stopTunnel(context)) == .identityRejected)
    } else {
      guard case .acknowledged = try await coordinator.execute(.stopTunnel(context)) else {
        Issue.record("an exact stop did not consume the independently recovered Off proof")
        return
      }
    }
    #expect(await lease.currentState() == .off)
    #expect(await lease.reconcileCount() == 1)
    #expect(await lease.counters() == (begin: 0, complete: 0))
    #expect(await tunnel.stopCalls == 0)
  }

  @Test func queryStatusDoesNotInferOwnerStoppedFromStableOwnerSnapshots()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let recovery = try recoveredStop(for: descriptor)
    let stopping = AuthorityOwnershipObservation(
      state: .stopping,
      lease: agreement(
        for: descriptor,
        mode: .systemProxy,
        leaseState: .stopping))
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let lease = RecordingEngineLease(
      observation: stopping,
      recoveredStop: recovery,
      completeError: AuthorityDomainError(code: .cleanupUnproven))
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: stopping,
      engineLease: lease)

    #expect(await failureCode(coordinator, .queryStatus) == .cleanupUnproven)
    #expect(await lease.recoverCount() == 1)
    #expect(await lease.counters() == (begin: 0, complete: 1))
    #expect(await lease.currentState() == .stopping)
  }

  @Test func queryStatusNeverRecoversQuarantinedAuthorityAsOff() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let quarantined = AuthorityOwnershipObservation(state: .quarantined, lease: nil)
    let lease = RecordingEngineLease(
      observation: quarantined,
      recoveredStop: try recoveredStop(for: descriptor))
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: quarantined,
      engineLease: lease)

    #expect(await failureCode(coordinator, .queryStatus) == .quarantined)
    #expect(await lease.recoverCount() == 0)
    #expect(await lease.counters() == (begin: 0, complete: 0))
  }

  @Test func queryStatusReconcilesRestartedAuthorityOnlyAfterBothOwnersProveOff()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      recoveryStatus: .disconnected)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(state: .recovering, lease: nil))
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .recovering, lease: nil),
      engineLease: lease)

    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("exact restart reconciliation did not return global Off")
      return
    }
    #expect((await proxy.counters()).ensure == 1)
    #expect(await lease.reconcileCount() == 1)
  }

  @Test func queryStatusKeepsAuthorityRecoveringForTransitionalManagedTunnel()
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      recoveryStatus: .connecting)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(state: .recovering, lease: nil))
    let coordinator = makeCoordinator(
      proxy: proxy,
      tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .recovering, lease: nil),
      engineLease: lease)

    let code = await failureCode(coordinator, .queryStatus)
    #expect(code == .cleanupUnproven)
    #expect(await lease.reconcileCount() == 1)
  }

  @Test func systemProxyRegistrationDenialFailsClosedBeforeAnyMutation() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor, registrationError: .registrationRequiresApproval)
    let preparer = RecordingSystemProxyStartPreparer()
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      systemProxyPreparer: preparer)

    let code = await failureCode(coordinator, .startSystemProxy(request))
    let proxyCounts = await proxy.counters()
    #expect(code == .proxyAgentApprovalRequired)
    #expect(proxyCounts.ensure == 1)
    #expect(await preparer.counters() == (prepare: 0, cancel: 0))
    // Registration denial fails closed before Authority preparation, runtime-byte
    // transfer, or owner start, and never falls back to the Tunnel owner.
    #expect(proxyCounts.start == 0)
    #expect(await proxy.transferredConfigurationDigests().isEmpty)
    let tunnelCounts = await tunnel.counters()
    #expect(tunnelCounts.install == 0)
    #expect(tunnelCounts.start == 0)
  }

  @Test func systemProxyReachesActiveOnlyOnExactAuthorityAgreement() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let preparer = RecordingSystemProxyStartPreparer()
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(
        state: .active, lease: agreement(for: descriptor, mode: .systemProxy)),
      systemProxyPreparer: preparer)

    guard case .runtime(let runtime) = try await coordinator.execute(.startSystemProxy(request))
    else {
      Issue.record("exact Authority agreement did not return a proxy runtime")
      return
    }
    #expect(runtime.owner == .proxyAgent)
    #expect(runtime.context == request.context)
    #expect(runtime.configDigest == request.configDigest.hex)
    #expect(runtime.ready)

    // The Authority-bound owner start is ordered after registration and carries
    // the exact in-memory runtime bytes; the Tunnel owner is never touched.
    let proxyCounts = await proxy.counters()
    #expect(proxyCounts.ensure == 2)
    #expect(proxyCounts.start == 1)
    #expect(await preparer.counters() == (prepare: 1, cancel: 0))
    let contexts = await proxy.authorizedContexts()
    #expect(contexts.count == 1)
    #expect(contexts.first?.operation.root.installationID.rawValue == descriptor.installationID)
    #expect(contexts.first?.operation.configSHA256 == descriptor.sha256)
    #expect(contexts.first?.operation.identitySHA256 == descriptor.identitySHA256)
    #expect(await proxy.transferredConfigurationDigests() == [descriptor.sha256.hex])
    let tunnelCounts = await tunnel.counters()
    #expect(tunnelCounts.start == 0)
  }

  @Test func systemProxyStartFailsClosedWhenAuthorityLeaseDisagrees() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let preparer = RecordingSystemProxyStartPreparer()
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    // The lease binds another configuration than the effective owner
    // descriptor, at the generation the Host prepared: activation is refused
    // and the already-started owner is rolled back to Off.
    let disagreeing = AuthorityOwnershipObservation(
      state: .active,
      lease: AuthorityLeaseAgreement(
        installationID: descriptor.installationID, epoch: descriptor.epoch,
        generation: descriptor.generation, ownerUID: 501, mode: .systemProxy,
        configSHA256: try SHA256Digest(hex: String(repeating: "e", count: 64)),
        identitySHA256: descriptor.identitySHA256, leaseState: .active))
    let lease = RecordingEngineLease(observation: disagreeing)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel, observation: disagreeing,
      systemProxyPreparer: preparer,
      engineLease: lease)

    let code = await failureCode(coordinator, .startSystemProxy(request))
    let proxyCounts = await proxy.counters()
    #expect(code == .identityRejected)
    #expect(proxyCounts.start == 1)
    #expect(proxyCounts.stop == 1)
    #expect(await preparer.counters() == (prepare: 1, cancel: 0))
    #expect(await lease.counters() == (begin: 1, complete: 1))
    // The disagreement never falls back to the Tunnel owner.
    let tunnelCounts = await tunnel.counters()
    #expect(tunnelCounts.start == 0)
  }

  @Test(arguments: [false, true])
  func tunnelTransfersRealCredentialFormatInDescriptorOrder(sharedReference: Bool) async throws {
    let first = CredentialReference(
      id: try #require(UUID(uuidString: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")),
      kind: .trojanPassword)
    let second =
      sharedReference
      ? first
      : CredentialReference(
        id: try #require(UUID(uuidString: "11111111-1111-4111-8111-111111111111")),
        kind: .trojanPassword)
    let slots = try [first, second].enumerated().map { index, reference in
      try CredentialSlot(
        reference: reference, target: .trojanPassword,
        outboundIndex: UInt16(index), jsonPointer: "/outbounds/\(index)/password")
    }
    let template = Data(
      #"{"outbounds":[{"type":"trojan","password":""},{"type":"trojan","password":""}]}"#.utf8)
    let expected = Data(
      (sharedReference
        ? #"{"outbounds":[{"type":"trojan","password":"first-test-secret"},{"type":"trojan","password":"first-test-secret"}]}"#
        : #"{"outbounds":[{"type":"trojan","password":"first-test-secret"},{"type":"trojan","password":"second-test-secret"}]}"#)
        .utf8)
    var entries = [
      try CredentialMaterialEntry(reference: first, secret: Data("first-test-secret".utf8))
    ]
    if !sharedReference {
      entries.append(
        try CredentialMaterialEntry(reference: second, secret: Data("second-test-secret".utf8)))
    }
    var material = try CredentialMaterial(entries: entries)
    defer { material.erase() }
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true),
      credentialSlots: slots, configuration: template)
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor, expectedInjectedConfiguration: expected)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(
        state: .active,
        lease: agreement(for: descriptor, mode: .tunnel)),
      credentialVault: StartCredentialVault(material: material))
    guard case .runtime(let runtime) = try await coordinator.execute(.startTunnel(request)) else {
      Issue.record("credential-bearing Tunnel did not reach runtime")
      return
    }
    #expect(runtime.ready)
    #expect(await tunnel.counters().start == 1)
    #expect(await proxy.counters().start == 0)
  }

  @Test func tunnelReachesActiveOnlyOnExactAuthorityAgreement() async throws {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(
        state: .active, lease: agreement(for: descriptor, mode: .tunnel)))

    guard case .runtime(let runtime) = try await coordinator.execute(.startTunnel(request)) else {
      Issue.record("exact Authority agreement did not return a tunnel runtime")
      return
    }
    #expect(runtime.owner == .packetTunnelSystemExtension)
    #expect(runtime.context == request.context)
    #expect(runtime.configDigest == request.configDigest.hex)
    #expect(runtime.ready)

    let tunnelCounts = await tunnel.counters()
    #expect(tunnelCounts.start == 1)
    // The Tunnel start path never starts the System Proxy owner as a fallback.
    let proxyCounts = await proxy.counters()
    #expect(proxyCounts.start == 0)
  }

  @Test func tunnelStartFailsClosedWhenAuthorityProvesGlobalOff() async throws {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(state: .off, lease: nil))
    // The provider reports active, but the Authority proves global Off: an
    // unresolved ownership ambiguity that must fail closed as Quarantined.
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)

    let code = await failureCode(coordinator, .startTunnel(request))
    // Provider active while the Authority proves global Off is an ambiguity that
    // fails closed as Quarantined. It neither activates nor falls back.
    #expect(code == .quarantined)
    #expect((await tunnel.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 1))
    let proxyCounts = await proxy.counters()
    #expect(proxyCounts.start == 0)
  }

  @Test func systemProxyStopRetriesOnlyIncompleteAuthorityCompletion() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let preparer = RecordingSystemProxyStartPreparer()
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .active,
        lease: agreement(for: descriptor, mode: .systemProxy)),
      completeFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(
        state: .active,
        lease: agreement(for: descriptor, mode: .systemProxy)),
      systemProxyPreparer: preparer,
      engineLease: lease)

    _ = try await coordinator.execute(.startSystemProxy(request))
    let first = await failureCode(coordinator, .stopSystemProxy(request.context))
    #expect(first == .unavailable)
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 1))

    guard case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("exact System Proxy stop retry was not acknowledged")
      return
    }
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 2))
  }

  /// A ProxyAgent whose engine could not be closed reports it and ends, so the
  /// stop's retry reaches a successor with no record of it. The Authority, which
  /// refuses to complete a stop its owner never attested, decides the retry: it
  /// reports the same unproven cleanup as the first stop, not a rejected
  /// configuration, and later retries ask only the Authority.
  @Test(arguments: [NativeStartMode.localProxy, .systemProxy])
  func stopRetriedAfterAnUnclosableAgentEndedReportsUnprovenCleanup(mode: NativeStartMode)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil, mode: mode)
    let descriptor = try request.descriptor(slot: mode.slot)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: [
        .agentFailure(
          EngineFailure(
            .agent(.engineUnclosable), message: "System Proxy could not close its runtime.")),
        .agentFailure(
          EngineFailure(
            .agent(.stopWithoutSession),
            message: "System Proxy holds no session for the stopped generation.")),
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: mode.slot.authorityMode))
    let lease = RecordingEngineLease(
      observation: ownership, completeError: AuthorityDomainError(code: .cleanupUnproven))
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(
      mode == .localProxy ? .startLocalProxy(request) : .startSystemProxy(request))
    let stop: NativeBridgeCommand =
      mode == .localProxy ? .stopLocalProxy(request.context) : .stopSystemProxy(request.context)

    #expect(await failureCode(coordinator, stop) == .cleanupUnproven)
    #expect(await lease.counters() == (begin: 1, complete: 0))
    #expect(await failureCode(coordinator, stop) == .cleanupUnproven)
    #expect((await proxy.counters()).stop == 2)
    #expect(await lease.counters() == (begin: 1, complete: 1))
    #expect(await failureCode(coordinator, stop) == .cleanupUnproven)
    #expect((await proxy.counters()).stop == 2)
    #expect(await lease.counters() == (begin: 1, complete: 2))
  }

  /// The Authority quarantines the stop of a ProxyAgent that ended without
  /// attesting it, and recovers once that process provably ended. The stop's
  /// retry then proves Off through the reconciliation a restart needs, instead
  /// of asking the Authority to complete a stop whose lease it released.
  @Test(arguments: [NativeStartMode.localProxy, .systemProxy])
  func stopRetriedAfterTheAuthorityRecoveredFromTheEndedAgentReachesOff(
    mode: NativeStartMode
  ) async throws {
    let request = try startRequest(tunnelOptions: nil, mode: mode)
    let descriptor = try request.descriptor(slot: mode.slot)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: [
        .agentFailure(
          EngineFailure(
            .agent(.engineUnclosable), message: "System Proxy could not close its runtime.")),
        .agentFailure(
          EngineFailure(
            .agent(.stopWithoutSession),
            message: "System Proxy holds no session for the stopped generation.")),
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: mode.slot.authorityMode))
    let lease = RecordingEngineLease(
      observation: ownership, completeError: AuthorityDomainError(code: .cleanupUnproven))
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(
      mode == .localProxy ? .startLocalProxy(request) : .startSystemProxy(request))
    let stop: NativeBridgeCommand =
      mode == .localProxy ? .stopLocalProxy(request.context) : .stopSystemProxy(request.context)
    #expect(await failureCode(coordinator, stop) == .cleanupUnproven)

    await lease.recoverFromEndedOwner(of: request.context)
    guard case .acknowledged = try await coordinator.execute(stop) else {
      Issue.record("the stop's retry did not reach Off once the Authority recovered")
      return
    }
    #expect((await proxy.counters()).stop == 2)
    #expect(await lease.counters() == (begin: 1, complete: 1))
    #expect(await lease.reconcileCount() == 1)
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("the recovered stop did not leave proven Off")
      return
    }
  }

  /// A stop the Authority could not order before it recovered has no lease to
  /// order any more: the owner is still stopped and the Host proves Off itself.
  /// A System Proxy owner already stopped once its settings were restored and
  /// the ordering failed, so the retry does not ask it again.
  @Test(arguments: [NativeStartMode.localProxy, .systemProxy])
  func stopUnorderedWhenTheAuthorityRecoveredEndsWithTheHostsOffProof(
    mode: NativeStartMode
  ) async throws {
    let request = try startRequest(tunnelOptions: nil, mode: mode)
    let descriptor = try request.descriptor(slot: mode.slot)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: mode.slot.authorityMode))
    let lease = RecordingEngineLease(observation: ownership, beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(
      mode == .localProxy ? .startLocalProxy(request) : .startSystemProxy(request))
    let stop: NativeBridgeCommand =
      mode == .localProxy ? .stopLocalProxy(request.context) : .stopSystemProxy(request.context)
    #expect(await failureCode(coordinator, stop) == .unavailable)
    #expect((await proxy.counters()).stop == (mode == .systemProxy ? 1 : 0))

    await lease.recoverFromEndedOwner(of: request.context)
    guard case .acknowledged = try await coordinator.execute(stop) else {
      Issue.record("an unordered stop did not reach Off once the Authority recovered")
      return
    }
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 2, complete: 0))
    #expect(await lease.reconcileCount() == 1)
  }

  /// The Authority quarantined the lease before the stop could order it, so the
  /// stop is left unordered. The owner then ended, the Authority recovered, and
  /// the app's next status query proved Off at this stop's generation. The
  /// stop's retry finds no lease to order and ends with that Off, instead of
  /// failing, and holding back every start, until the app is relaunched. A
  /// System Proxy stop restored the settings first, so it asked the owner to
  /// stop at once; that owner held no session, so the retry asks it again.
  @Test(arguments: [NativeStartMode.localProxy, .systemProxy])
  func stopUnorderedBeforeTheAuthorityReachedOffEndsWithItsGenerationsOff(
    mode: NativeStartMode
  ) async throws {
    let request = try startRequest(tunnelOptions: nil, mode: mode)
    let descriptor = try request.descriptor(slot: mode.slot)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: [
        .agentFailure(
          EngineFailure(
            .agent(.stopWithoutSession),
            message: "System Proxy holds no session for the stopped generation."))
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: mode.slot.authorityMode))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(
      mode == .localProxy ? .startLocalProxy(request) : .startSystemProxy(request))
    let stop: NativeBridgeCommand =
      mode == .localProxy ? .stopLocalProxy(request.context) : .stopSystemProxy(request.context)
    await lease.quarantine()
    #expect(await failureCode(coordinator, stop) == .staleOperation)
    #expect((await proxy.counters()).stop == (mode == .systemProxy ? 1 : 0))

    await proxy.simulateEnded()
    await lease.recoverFromEndedOwner(of: request.context)
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("the status query did not reconcile the recovered Authority")
      return
    }
    #expect(await lease.reconcileCount() == 1)

    guard case .acknowledged = try await coordinator.execute(stop) else {
      Issue.record("the unordered stop did not end with its generation's Off")
      return
    }
    #expect((await proxy.counters()).stop == (mode == .systemProxy ? 2 : 1))
    #expect(await lease.counters() == (begin: 2, complete: 0))
    #expect(await lease.reconcileCount() == 1)
    // No stop transaction is left: the same stop is acknowledged from Off.
    guard case .acknowledged = try await coordinator.execute(stop) else {
      Issue.record("a stop transaction outlived its proven Off")
      return
    }
    #expect(await lease.counters() == (begin: 2, complete: 0))
  }

  /// A later start passed this stop's generation while the stop waited, so the
  /// stop's lease ended through a proven Off. The unordered stop stops its own
  /// owner and ends once that owner is Off, instead of failing, and holding
  /// back every start, until the app is relaunched.
  @Test func stopUnorderedEndsOnceTheAuthorityPassedItsGeneration() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    await lease.quarantine()
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .staleOperation)

    await proxy.simulateEnded()
    await lease.recoverFromEndedOwner(of: try context(request, generation: 8))
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("the status query did not reconcile the recovered Authority")
      return
    }
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("a stop whose generation the Authority passed did not end")
      return
    }
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 2, complete: 0))
    #expect(await lease.reconcileCount() == 1)
  }

  /// The stop could not be ordered, and a later start passed its generation
  /// before the retry. Its owner is Off, so the stop ends without reconciling
  /// or completing anything at the Authority, and the next start is admitted.
  /// A System Proxy owner already stopped once its settings were restored and
  /// the ordering failed.
  @Test(arguments: [NativeStartMode.localProxy, .systemProxy])
  func anUnorderedStopTheAuthorityPassedEndsAndAdmitsTheNextStart(
    mode: NativeStartMode
  ) async throws {
    let request = try startRequest(tunnelOptions: nil, mode: mode)
    let descriptor = try request.descriptor(slot: mode.slot)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let preparer = RecordingSystemProxyStartPreparer()
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: mode.slot.authorityMode))
    let lease = RecordingEngineLease(observation: ownership, beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: preparer, engineLease: lease)
    _ = try await coordinator.execute(
      mode == .localProxy ? .startLocalProxy(request) : .startSystemProxy(request))
    let stop: NativeBridgeCommand =
      mode == .localProxy ? .stopLocalProxy(request.context) : .stopSystemProxy(request.context)
    #expect(await failureCode(coordinator, stop) == .unavailable)
    #expect((await proxy.counters()).stop == (mode == .systemProxy ? 1 : 0))

    await lease.passGeneration(to: try context(request, generation: 8), state: .off)
    guard case .acknowledged = try await coordinator.execute(stop) else {
      Issue.record("a stop whose generation the Authority passed did not end")
      return
    }
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 2, complete: 0))
    #expect(await lease.reconcileCount() == 0)
    let next = try startRequest(tunnelOptions: nil, mode: mode, generation: 9)
    _ = await failureCode(
      coordinator, mode == .localProxy ? .startLocalProxy(next) : .startSystemProxy(next))
    #expect(await preparer.prepareCalls == 2)
  }

  /// The stop could not be ordered, and another user's app, with its own
  /// installation, started from a proven Off before the retry. The stop's owner
  /// is Off, so the stop ends without reconciling or completing anything at the
  /// Authority, and the next start is admitted.
  @Test(arguments: [NativeStartMode.localProxy, .systemProxy])
  func anUnorderedStopEndsOnceAnotherInstallationStarted(mode: NativeStartMode) async throws {
    let request = try startRequest(tunnelOptions: nil, mode: mode)
    let descriptor = try request.descriptor(slot: mode.slot)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let preparer = RecordingSystemProxyStartPreparer()
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: mode.slot.authorityMode))
    let lease = RecordingEngineLease(observation: ownership, beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: preparer, engineLease: lease)
    _ = try await coordinator.execute(
      mode == .localProxy ? .startLocalProxy(request) : .startSystemProxy(request))
    let stop: NativeBridgeCommand =
      mode == .localProxy ? .stopLocalProxy(request.context) : .stopSystemProxy(request.context)
    #expect(await failureCode(coordinator, stop) == .unavailable)

    await lease.passGeneration(
      to: try EngineCommandContext(installationID: UUID(), configEpoch: 1, generation: 1),
      state: .off)
    guard case .acknowledged = try await coordinator.execute(stop) else {
      Issue.record("a stop whose lease another installation's start ended did not end")
      return
    }
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 2, complete: 0))
    #expect(await lease.reconcileCount() == 0)
    let next = try startRequest(tunnelOptions: nil, mode: mode, generation: 9)
    _ = await failureCode(
      coordinator, mode == .localProxy ? .startLocalProxy(next) : .startSystemProxy(next))
    #expect(await preparer.prepareCalls == 2)
  }

  /// The stop was ordered, and the owner stopped, but a later start passed the
  /// generation before the Authority completed the stop. The stop ends with
  /// its own owner Off, whatever later lease the Authority holds, and the
  /// status then reports that lease as busy.
  @Test func anOrderedStopTheAuthorityPassedEndsWhileALaterLeaseIsActive() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let later = try startRequest(tunnelOptions: nil, generation: 8).descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership, completeFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .unavailable)
    #expect(await lease.counters() == (begin: 1, complete: 1))

    await lease.passGeneration(
      to: try context(request, generation: 8), state: .active,
      lease: agreement(for: later, mode: .systemProxy))
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("an ordered stop whose generation the Authority passed did not end")
      return
    }
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 2))
    #expect(await lease.reconcileCount() == 0)
    #expect(await failureCode(coordinator, .queryStatus) == .busy)
  }

  /// The Authority passed the stop's generation, but the stop's own owner is
  /// not Off: it failed at the stop's generation, which leaves cleanup
  /// unproven, or a later start holds it, which is busy. Either way the stop
  /// stays pending and holds back starts, and it ends once the owner is Off.
  @Test(arguments: [false, true])
  func aStopTheAuthorityPassedWaitsForItsOwnOwner(laterStartHoldsIt: Bool) async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let later = try startRequest(tunnelOptions: nil, generation: 8).descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let preparer = RecordingSystemProxyStartPreparer()
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership, completeFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: preparer, engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .unavailable)

    await lease.passGeneration(to: try context(request, generation: 8), state: .off)
    await proxy.report(
      laterStartHoldsIt
        ? .proxyActive(configuration: later, sequence: 3)
        : try EngineSnapshot(
          mode: .systemProxy,
          state: .failed(
            EngineFailure(
              code: "runtime-failed", message: "Runtime stopped unexpectedly.",
              isRetryable: false)),
          configuration: descriptor, sequence: 3))
    #expect(
      await failureCode(coordinator, .stopSystemProxy(request.context))
        == (laterStartHoldsIt ? .busy : .cleanupUnproven))
    #expect(
      await failureCode(
        coordinator, .startSystemProxy(try startRequest(tunnelOptions: nil, generation: 9)))
        == .cleanupUnproven)
    #expect(await preparer.prepareCalls == 1)

    await proxy.report(nil)
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the stop did not end once its own owner was Off")
      return
    }
    #expect((await proxy.counters()).stop == 1)
  }

  /// An unordered stop ends only once the Authority settled its lease: Off at
  /// the stop's generation, or a cursor past it. A quarantined Authority, or
  /// one that lost its store and holds no record of any generation, settled
  /// nothing, so the retry fails without asking the owner, and starts stay
  /// held back. A Local Proxy stop changes nothing before it is ordered, so its
  /// owner still runs.
  @Test(arguments: [false, true])
  func anUnorderedStopTheAuthorityDidNotSettleFails(storeLost: Bool) async throws {
    let request = try startRequest(tunnelOptions: nil, mode: .localProxy)
    let descriptor = try request.descriptor(slot: .localProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .localProxy))
    let lease = RecordingEngineLease(observation: ownership, beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startLocalProxy(request))
    #expect(await failureCode(coordinator, .stopLocalProxy(request.context)) == .unavailable)

    if storeLost {
      await lease.loseStore()
    } else {
      await lease.quarantine()
    }
    #expect(await failureCode(coordinator, .stopLocalProxy(request.context)) == .staleOperation)
    #expect((await proxy.counters()).stop == 0)
    let next = try startRequest(tunnelOptions: nil, mode: .localProxy, generation: 9)
    #expect(await failureCode(coordinator, .startLocalProxy(next)) == .cleanupUnproven)
  }

  /// An explicit stop reaches an owner that already ended while a later start
  /// is stopping at the Authority. That start's lease is not this stop's, so
  /// the stop ends with its own owner Off before it looks at that lease.
  @Test func anExplicitStopOfAnEndedOwnerEndsWhileALaterStartIsStopping() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let later = try startRequest(tunnelOptions: nil, generation: 8).descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(
      observation: ownership, recoveredStop: try recoveredStop(for: later))
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))

    await proxy.simulateEnded()
    await lease.passGeneration(
      to: try context(request, generation: 8), state: .stopping,
      lease: agreement(for: later, mode: .systemProxy, leaseState: .stopping))
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the stop of an ended owner did not end")
      return
    }
    #expect((await proxy.counters()).stop == 0)
    #expect(await lease.recoverCount() == 0)
    #expect(await lease.counters() == (begin: 0, complete: 0))
  }

  /// The Authority quarantines a stop whose owner never attested it once the
  /// stop deadline passes, while a ProxyAgent that could not close its engine
  /// runs at least 11 seconds. A retry in between reaches the successor, which
  /// holds no session, and fails at the quarantined Authority. The stop keeps
  /// its ordering and its stopped owner, so the retry after the Authority
  /// recovered asks neither of them again and reconciles Off once.
  @Test func stopRetriedWhileTheAuthorityQuarantinesKeepsItsProgress() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: [
        .agentFailure(
          EngineFailure(
            .agent(.engineUnclosable), message: "System Proxy could not close its runtime.")),
        .agentFailure(
          EngineFailure(
            .agent(.stopWithoutSession),
            message: "System Proxy holds no session for the stopped generation.")),
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .cleanupUnproven)
    #expect(await lease.counters() == (begin: 1, complete: 0))

    await lease.quarantine()
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .cleanupUnproven)
    #expect((await proxy.counters()).stop == 2)
    #expect(await lease.counters() == (begin: 1, complete: 1))

    await lease.recoverFromEndedOwner(of: request.context)
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the stop did not reach Off once the Authority recovered")
      return
    }
    #expect((await proxy.counters()).stop == 2)
    #expect(await lease.counters() == (begin: 1, complete: 2))
    #expect(await lease.reconcileCount() == 1)
  }

  /// An Authority that fails the check of this stop's Off reports its own
  /// cause, as every other Authority call of the stop does.
  @Test func aFailedCompletedStopCheckReportsTheAuthoritysCause() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership, beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .unavailable)

    await lease.recoverFromEndedOwner(of: request.context)
    await lease.failNextStopResolution(
      with: AuthorityDomainError(code: .globalAuthorityUnavailable))
    #expect(
      await failureCode(coordinator, .stopSystemProxy(request.context))
        == .globalAuthorityUnavailable)
  }

  /// A restarted Authority whose cursor passed this stop's generation needs
  /// no reconciliation for this stop: its lease ended, and the stop ends with
  /// its own owner Off.
  @Test func recoveredStopTheAuthorityPassedEndsWithItsOwnersOff() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: [
        .agentFailure(
          EngineFailure(
            .agent(.engineUnclosable), message: "System Proxy could not close its runtime."))
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .cleanupUnproven)

    await lease.recoverFromEndedOwner(of: try context(request, generation: 8))
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("a recovered stop whose generation the Authority passed did not end")
      return
    }
    #expect((await proxy.counters()).stop == 2)
    #expect(await lease.reconcileCount() == 0)
  }

  /// An Authority never reports Off at an earlier generation than one it
  /// prepared. Should a recovered one reconcile to such an Off anyway, that
  /// Off does not prove this stop.
  @Test func recoveredStopRequiresAnOffCursorAtOrPastItsGeneration() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: [
        .agentFailure(
          EngineFailure(
            .agent(.engineUnclosable), message: "System Proxy could not close its runtime."))
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .cleanupUnproven)

    await lease.recoverFromEndedOwner(of: try context(request, generation: 6))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .cleanupUnproven)
    #expect(await lease.reconcileCount() == 1)
  }

  /// A ProxyAgent answers a stop as stale when it holds a session of another
  /// generation. That owner has not ended, so the stop fails without asking the
  /// Authority to complete it. A ProxyAgent of an earlier build answers a stop
  /// without a session the same way, and fails the same, as every released
  /// Host failed it.
  @Test func staleStopForAnotherGenerationIsNotTakenForAnEndedOwner() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: [
        .agentFailure(
          EngineFailure(
            .agent(.staleStopRequest),
            message: "System Proxy stop does not match the active generation."))
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))

    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .identityRejected)
    #expect((await proxy.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 0))
  }

  /// A ProxyAgent that attested Stopped can still end before its reply arrives.
  /// The retry's successor has no record of the stop, and the Authority, which
  /// holds that attestation, completes it, so the Host still proves Off.
  @Test func stopRetriedAfterTheAgentEndedCompletesWhenItHadAttestedStopped() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: [
        .transportUnavailable("The ProxyAgent connection was interrupted."),
        .agentFailure(
          EngineFailure(
            .agent(.stopWithoutSession),
            message: "System Proxy holds no session for the stopped generation.")),
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))

    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .unavailable)
    guard case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("a stop retried after its attested owner ended was not acknowledged")
      return
    }
    #expect((await proxy.counters()).stop == 2)
    #expect(await lease.counters() == (begin: 1, complete: 1))
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("a stop retried after its attested owner ended did not reach proven Off")
      return
    }
  }

  @Test func tunnelStopRetriesOnlyIncompleteAuthorityCompletion() async throws {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .active,
        lease: agreement(for: descriptor, mode: .tunnel)),
      completeFailures: 1)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(
        state: .active,
        lease: agreement(for: descriptor, mode: .tunnel)),
      engineLease: lease)

    _ = try await coordinator.execute(.startTunnel(request))
    let first = await failureCode(coordinator, .stopTunnel(request.context))
    #expect(first == .unavailable)
    #expect((await tunnel.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 1))

    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("exact Tunnel stop retry was not acknowledged")
      return
    }
    #expect((await tunnel.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 2))
  }

  /// A later start passed this Tunnel stop's generation and wrote its own
  /// manager, so Network Extension answers the stop as stale. The Authority
  /// holds no lease of the stop, so nothing of it is left to stop: the stop
  /// ends once the tunnel is Off.
  @Test func aReleasedTunnelStopEndsWhenALaterManagerReplacedItsOwn() async throws {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .tunnel))
    let lease = RecordingEngineLease(observation: ownership, beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: ownership, engineLease: lease)
    _ = try await coordinator.execute(.startTunnel(request))
    #expect(await failureCode(coordinator, .stopTunnel(request.context)) == .unavailable)
    #expect((await tunnel.counters()).stop == 0)

    await tunnel.replaceManager(sessionRuns: false)
    await lease.passGeneration(to: try context(request, generation: 8), state: .off)
    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("a Tunnel stop whose manager a later start replaced did not end")
      return
    }
    #expect((await tunnel.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 2, complete: 0))
  }

  /// While the Authority stops this Tunnel stop's lease, a manager of another
  /// configuration is no answer for it: the stop fails as stale.
  @Test func anOrderedTunnelStopFailsWhenAnotherManagerAnswersIt() async throws {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .tunnel))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: ownership, engineLease: lease)
    _ = try await coordinator.execute(.startTunnel(request))

    await tunnel.replaceManager(sessionRuns: true)
    #expect(await failureCode(coordinator, .stopTunnel(request.context)) == .identityRejected)
    #expect((await tunnel.counters()).stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 0))
  }

  /// An explicit Tunnel stop whose generation the Authority passed skips the
  /// status barrier, so it keeps that barrier's rule itself: it ends only once
  /// no Tunnel preference write awaits reconciliation.
  @Test func anExplicitTunnelStopTheAuthorityPassedWaitsForThePreferenceJournal()
    async throws
  {
    let request = try startRequest(tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let later = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true), generation: 8
    ).descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .tunnel))
    let lease = RecordingEngineLease(observation: ownership, beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: ownership, engineLease: lease)
    _ = try await coordinator.execute(.startTunnel(request))
    #expect(await failureCode(coordinator, .stopTunnel(request.context)) == .unavailable)

    await tunnel.replaceManager(sessionRuns: false)
    await tunnel.injectPendingPreferenceMutation(later)
    await lease.passGeneration(to: try context(request, generation: 8), state: .off)
    #expect(await failureCode(coordinator, .stopTunnel(request.context)) == .cleanupUnproven)
    #expect((await tunnel.counters()).stop == 1)

    try await tunnel.finishPreferenceCompensation(expectedConfiguration: later)
    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("the Tunnel stop did not end once the preference journal settled")
      return
    }
    #expect((await tunnel.counters()).stop == 1)
  }

  /// The failed start's preferences were not restored before a later start
  /// passed its generation, whether its stop had been ordered or not. The
  /// cleanup restores them once, asks the Authority for nothing that later
  /// start holds, and ends with the tunnel Off.
  @Test(arguments: [false, true])
  func tunnelCleanupFinishesOnceTheAuthorityPassedItsGeneration(stopOrdered: Bool)
    async throws
  {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startPendingPreferenceDescriptor: descriptor,
      failedStartSnapshot: TunnelStartupFailure.engineUnclosable,
      reportsAsynchronousStartFailure: true,
      compensationFailures: stopOrdered ? 1 : 0)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(for: descriptor, mode: .tunnel, leaseState: .stopping)),
      beginFailures: stopOrdered ? 0 : 1)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)
    #expect(await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven)
    #expect(await tunnel.compensationCounts().compensate == 0)

    await lease.passGeneration(to: try context(request, generation: 8), state: .off)
    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("the failed start's cleanup did not finish once the Authority passed it")
      return
    }
    #expect(await tunnel.compensationCounts() == (compensate: 1, finish: 1))
    #expect(await lease.reconcileCount() == 0)
    #expect(await lease.counters().complete == (stopOrdered ? 1 : 0))
    guard case .status(.off) = try await coordinator.execute(.queryStatus) else {
      Issue.record("the cleanup did not leave proven Off")
      return
    }
  }

  /// Another user's app, with its own installation, started from a proven Off
  /// before a failed Tunnel start's cleanup restored its preferences. The
  /// cleanup's compensation learns that the Authority passed the generation,
  /// which lets it leave the preferences that later start wrote.
  @Test func aTunnelCleanupLearnsAnotherInstallationPassedItsGeneration() async throws {
    let request = try startRequest(
      tunnelOptions: try TunnelNetworkOptions(ipv6Enabled: true))
    let descriptor = try request.descriptor(slot: .tunnel)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      startPendingPreferenceDescriptor: descriptor,
      failedStartSnapshot: TunnelStartupFailure.engineUnclosable,
      reportsAsynchronousStartFailure: true)
    let lease = RecordingEngineLease(
      observation: AuthorityOwnershipObservation(
        state: .stopping,
        lease: agreement(for: descriptor, mode: .tunnel, leaseState: .stopping)),
      beginFailures: 1)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor), tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: lease)
    #expect(await failureCode(coordinator, .startTunnel(request)) == .cleanupUnproven)

    await tunnel.askWhetherGenerationPassed()
    await lease.passGeneration(
      to: try EngineCommandContext(installationID: UUID(), configEpoch: 1, generation: 1),
      state: .off)
    guard case .acknowledged = try await coordinator.execute(.stopTunnel(request.context)) else {
      Issue.record("the failed start's cleanup did not finish once another installation started")
      return
    }
    #expect(await tunnel.generationPassedAnswers == [true])
    #expect(await tunnel.compensationCounts() == (compensate: 1, finish: 1))
    #expect(await lease.reconcileCount() == 0)
  }

  /// A System Proxy stop has the ProxyAgent give the OS back its settings
  /// before the Authority orders the stop, and only then. A retry of a stop
  /// the Authority already ordered does not ask again, whether the owner
  /// stopped or its stop failed: the owner's own stop restores what is left.
  @Test(arguments: [false, true])
  func aSystemProxyStopRestoresItsSettingsBeforeTheAuthorityOrdersIt(ownerStopFails: Bool)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let events = NativeCleanupEventLog()
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: ownerStopFails
        ? [.transportUnavailable("The ProxyAgent connection was interrupted.")] : [],
      events: events)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(
      observation: ownership, completeFailures: ownerStopFails ? 0 : 1, cleanupEvents: events)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .unavailable)
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the System Proxy stop did not end")
      return
    }
    #expect(await proxy.restoresBeforeStop == [descriptor])
    #expect(
      events.events
        == (ownerStopFails
          ? ["restore-before-stop", "begin-stop", "proxy-stop", "proxy-stop", "complete-stop"]
          : [
            "restore-before-stop", "begin-stop", "proxy-stop", "complete-stop", "complete-stop",
          ]))
  }

  /// A start whose readiness the Host could not confirm is rolled back. The
  /// user did not ask for Off, so the rollback restores nothing first: the
  /// Authority orders the stop, and the owner's own stop restores its
  /// settings.
  @Test func aRollbackRestoresNoSettingsBeforeItsStop() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let events = NativeCleanupEventLog()
    let proxy = StartableProxyAgent(descriptor: descriptor, events: events)
    // The owner's readiness has not reached the Authority yet, so the Host
    // cannot confirm the start.
    let ownership = AuthorityOwnershipObservation(
      state: .starting,
      lease: agreement(for: descriptor, mode: .systemProxy, leaseState: .starting))
    let lease = RecordingEngineLease(observation: ownership, cleanupEvents: events)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    #expect(await failureCode(coordinator, .startSystemProxy(request)) == .busy)
    #expect(await proxy.restoresBeforeStop.isEmpty)
    #expect(events.events == ["begin-stop", "proxy-stop", "complete-stop"])
  }

  /// Ordering a stop the user asked for can fail once the ProxyAgent restored
  /// its settings. The settings then select no listener, so the owner stops
  /// at once, and the status no longer reports System Proxy running; the
  /// retry has the Authority order and complete the stop. A local stop that
  /// fails too is reported with the ordering failure, and the retry restores
  /// and stops again.
  @Test(arguments: [false, true])
  func aStopWhoseOrderingFailsAfterItsRestoreStopsTheOwnerLocally(localStopFails: Bool)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let events = NativeCleanupEventLog()
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      stopFailures: localStopFails
        ? [.transportUnavailable("The ProxyAgent connection was interrupted.")] : [],
      events: events)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(
      observation: ownership, beginFailures: 1, cleanupEvents: events)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))

    let stopFailure = await failure(coordinator, .stopSystemProxy(request.context))
    #expect(stopFailure?.code == .unavailable)
    #expect(stopFailure?.message.contains("Local stop also failed") == localStopFails)
    #expect(events.events == ["restore-before-stop", "begin-stop", "proxy-stop"])
    if !localStopFails,
      case .status(.systemProxy) = try? await coordinator.execute(.queryStatus)
    {
      Issue.record("System Proxy was still reported running after its owner stopped")
    }

    events.removeAll()
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the retried stop did not end")
      return
    }
    #expect(
      events.events
        == (localStopFails
          ? ["restore-before-stop", "begin-stop", "proxy-stop", "complete-stop"]
          : ["begin-stop", "complete-stop"]))
  }

  /// A restore before the stop that fails asks the Authority for nothing:
  /// System Proxy keeps running, the status still reports it, and the stop
  /// can be asked again.
  @Test func aStopWhoseSettingsCannotBeRestoredKeepsSystemProxyRunning() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      restoreBeforeStopFailures: [
        .agentFailure(
          EngineFailure(
            .agent(.preferencesFailed), message: "System Proxy settings were not restored."))
      ])
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startSystemProxy(request))
    #expect(
      await failureCode(coordinator, .stopSystemProxy(request.context))
        == .systemProxyPreferencesFailed)
    #expect(await lease.counters() == (begin: 0, complete: 0))
    #expect((await proxy.counters()).stop == 0)
    guard case .status(.systemProxy(let runtime)) = try await coordinator.execute(.queryStatus)
    else {
      Issue.record("System Proxy was not reported running after its restore failed")
      return
    }
    #expect(runtime.context == request.context)

    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the retried stop did not end")
      return
    }
    #expect(await proxy.restoresBeforeStop == [descriptor, descriptor])
    #expect(await lease.counters() == (begin: 1, complete: 1))
  }

  /// A ProxyAgent of an earlier build cannot restore before its stop, and
  /// one whose build cannot be told may be one, as a running agent whose
  /// bundle an install replaced is. Neither is asked: its session stops as
  /// that build stops it.
  @Test(arguments: [false, true])
  func aStopOfAnEarlierProxyAgentBuildNeedsNoRestoreBeforeIt(inspectionFails: Bool)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let events = NativeCleanupEventLog()
    let proxy = StartableProxyAgent(descriptor: descriptor, events: events)
    await proxy.simulateExistingActiveSession()
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(observation: ownership, cleanupEvents: events)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      engineLease: lease,
      serviceBuildObserver: EarlierProxyBuildObserver(fails: inspectionFails))
    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the earlier build's session did not stop")
      return
    }
    #expect(events.events == ["begin-stop", "proxy-stop", "complete-stop"])
    #expect(await proxy.restoresBeforeStop.isEmpty)
  }

  /// A stop that restored nothing first changed nothing before its ordering
  /// failed, so it stops no owner locally either: System Proxy keeps running
  /// with its settings until the retry. The retry orders the stop and stops
  /// the owner.
  @Test func aStopThatRestoredNothingFirstStopsNoOwnerWhenItsOrderingFails() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let events = NativeCleanupEventLog()
    let proxy = StartableProxyAgent(descriptor: descriptor, events: events)
    await proxy.simulateExistingActiveSession()
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let lease = RecordingEngineLease(
      observation: ownership, beginFailures: 1, cleanupEvents: events)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      engineLease: lease, serviceBuildObserver: EarlierProxyBuildObserver(fails: false))
    #expect(await failureCode(coordinator, .stopSystemProxy(request.context)) == .unavailable)
    #expect(events.events == ["begin-stop"])

    guard
      case .acknowledged = try await coordinator.execute(.stopSystemProxy(request.context))
    else {
      Issue.record("the retried stop did not end")
      return
    }
    #expect(events.events == ["begin-stop", "begin-stop", "proxy-stop", "complete-stop"])
  }

  /// A Local Proxy session applied no System Proxy settings, so its stop
  /// restores nothing before the Authority orders it.
  @Test func aLocalProxyStopRestoresNothingBeforeIt() async throws {
    let request = try startRequest(tunnelOptions: nil, mode: .localProxy)
    let descriptor = try request.descriptor(slot: .localProxy)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let ownership = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .localProxy))
    let lease = RecordingEngineLease(observation: ownership)
    let coordinator = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor), observation: ownership,
      systemProxyPreparer: RecordingSystemProxyStartPreparer(), engineLease: lease)
    _ = try await coordinator.execute(.startLocalProxy(request))
    guard case .acknowledged = try await coordinator.execute(.stopLocalProxy(request.context))
    else {
      Issue.record("the Local Proxy stop did not end")
      return
    }
    #expect(await proxy.restoresBeforeStop.isEmpty)
    #expect((await proxy.counters()).stop == 1)
  }

  /// Another user's lease is no state this Host can observe. The status is
  /// busy, which a later read settles, not a rejected identity, which no read
  /// settles.
  @Test func aStatusQueryWaitsOutAnotherUsersLease() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let coordinator = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor),
      tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      engineLease: ConflictingEngineLease())
    #expect(await failureCode(coordinator, .queryStatus) == .busy)
  }
}

@Suite struct ServiceBuildUpgradeTests {
  @Test func oldActiveRemainsObservableAndStopsBeforeOrderedUpgrade() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let active = AuthorityOwnershipObservation(
      state: .active, lease: agreement(for: descriptor, mode: .systemProxy))
    let proxy = StartableProxyAgent(descriptor: descriptor)
    await proxy.simulateExistingActiveSession()
    let lease = RecordingEngineLease(observation: active)
    let services = ServiceUpgradeFixture()
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: active, engineLease: lease,
      serviceBuildObserver: services, serviceMaintainer: services)

    guard case .status(.systemProxy(let runtime)) = try await subject.execute(.queryStatus) else {
      Issue.record("Old active owner was hidden by the version gate")
      return
    }
    #expect(runtime == (try NativeBridgeCoordinator.runtime(descriptor: descriptor, proxy: true)))
    #expect(await subject.serviceBuildUpgradePending)
    #expect(services.mutations.isEmpty)
    #expect(await proxy.counters().stop == 0)
    let initialInspections = services.inspectionCount
    _ = try await subject.execute(.queryStatus)
    #expect(services.inspectionCount == initialInspections)
    #expect(await failureCode(subject, .startSystemProxy(request)) == .busy)
    #expect(await proxy.counters().start == 1)
    #expect(services.mutations.isEmpty)

    #expect(try await subject.execute(.stopSystemProxy(request.context)) == .acknowledged)
    #expect(await proxy.counters().stop == 1)
    #expect(await lease.counters() == (begin: 1, complete: 1))
    #expect(services.mutations.isEmpty)
    #expect(try await subject.execute(.queryStatus) == .status(.off))
    #expect(
      services.mutations == [
        "unregister:proxyAgent", "unregister:globalAuthority",
        "register:globalAuthority", "register:proxyAgent",
      ])
    #expect(try services.inspect().isCurrent)
    #expect(!(await subject.serviceBuildUpgradePending))
    let completedInspections = services.inspectionCount
    for _ in 0..<12 { #expect(try await subject.execute(.queryStatus) == .status(.off)) }
    #expect(services.inspectionCount == completedInspections)
  }

  @Test func transientIdentityFailureCanRecoverWithUnchangedRegistrationPair() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(inspectionFailures: 1)
    services.markCurrent()
    let subject = makeCoordinator(
      proxy: StartableProxyAgent(descriptor: descriptor),
      tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    #expect(await failureCode(subject, .queryStatus) == .identityRejected)
    #expect(services.inspectionCount == 1)
    #expect(try await subject.execute(.queryStatus) == .status(.off))
    #expect(services.inspectionCount == 2)
    #expect(services.mutations.isEmpty)
    #expect(try await subject.execute(.queryStatus) == .status(.off))
    #expect(services.inspectionCount == 2)
  }

  @Test func cachedStatusNeverAuthorizesNewOperationsAfterServiceChange() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture()
    services.markCurrent()
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    #expect(try await subject.execute(.queryStatus) == .status(.off))
    #expect(services.inspectionCount == 1)
    services.markOld()
    #expect(await failureCode(subject, .authorizeSystemProxy) == .busy)
    #expect(services.inspectionCount == 2)
    #expect(await proxy.authorizationCalls == 0)
    #expect(services.mutations.isEmpty)
    #expect(try await subject.execute(.authorizeSystemProxyRestoration) == .acknowledged)
    #expect(await proxy.authorizationCalls == 1)
    #expect(services.inspectionCount == 2)
  }

  @Test func partialHandoffFailureDoesNotFallThroughToAutoRegisteringQuery() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(failAfterProxyUnregister: true)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    _ = await failureCode(subject, .queryStatus)
    #expect(services.mutations == ["unregister:proxyAgent"])
    #expect(services.status(of: .proxyAgent) == .notRegistered)
    // Only the pre-handoff Off query may run. A fallback would call ensureRegistered again.
    #expect(await proxy.counters().ensure == 1)
    #expect(services.inspectionCount == 2)
    #expect(await subject.serviceBuildUpgradePending)
  }
}

extension ServiceBuildUpgradeTests {
  @Test func orphanedProxyOffResumesOrderedUpgradeWithoutStartingAnEngine() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(authorityStatus: .notRegistered)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    do {
      #expect(try await subject.execute(.queryStatus) == .status(.off))
    } catch {
      let counters = await proxy.counters()
      Issue.record(
        "Stable-Off mixed pair failed: \(error); ordinary query ensure=\(counters.ensure), snapshot=\(counters.snapshot)"
      )
    }
    #expect(
      services.mutations == [
        "unregister:proxyAgent", "register:globalAuthority", "register:proxyAgent",
      ])
    #expect(try services.inspect().isCurrent)
    #expect(!(await subject.serviceBuildUpgradePending))
    #expect(await proxy.counters().start == 0)
    #expect(await proxy.counters().stop == 0)
  }

  private enum OrphanedProxyFailure: CaseIterable, Sendable {
    case active, failed, unknown
  }

  @Test(arguments: OrphanedProxyFailure.allCases, [false, true])
  private func orphanedProxyMustRemainStrictlyOffUntilRetirement(
    failure: OrphanedProxyFailure, changesAfterFirstProof: Bool
  ) async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let unsafe: EngineSnapshot
    switch failure {
    case .active:
      unsafe = .proxyActive(configuration: descriptor, sequence: 1)
    case .failed:
      unsafe = try EngineSnapshot(
        mode: .systemProxy,
        state: .failed(
          EngineFailure(code: "fixture-failed", message: "Fixture failure", isRetryable: false)),
        configuration: descriptor, sequence: 1)
    case .unknown:
      unsafe = .off  // The transport throws before returning this snapshot.
    }
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      snapshotSequence: changesAfterFirstProof ? [.off, unsafe] : [unsafe],
      snapshotErrorAt: failure == .unknown ? (changesAfterFirstProof ? 2 : 1) : nil)
    let services = ServiceUpgradeFixture(authorityStatus: .notRegistered)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    #expect(
      await failureCode(subject, .queryStatus) == (failure == .unknown ? .unavailable : .busy))
    #expect(services.mutations.isEmpty)
    #expect(await proxy.counters().snapshot == (changesAfterFirstProof ? 2 : 1))
    #expect(await proxy.counters().ensure == 0)
    #expect(await proxy.counters().start == 0)
    #expect(await proxy.counters().stop == 0)
    #expect(await subject.serviceBuildUpgradePending)
  }

  @Test(arguments: [1, 2, 3])
  func orphanedUpgradeRejectsConflictingIdentityBeforeRetirementAndBeforeStart(
    conflictingInspection: Int
  ) async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(
      authorityStatus: .notRegistered, conflictingInspection: conflictingInspection)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    let command: NativeBridgeCommand =
      conflictingInspection < 3 ? .queryStatus : .startSystemProxy(request)
    #expect(await failureCode(subject, command) == .identityRejected)
    if conflictingInspection < 3 {
      #expect(services.mutations.isEmpty)
      #expect(await proxy.counters().ensure == 0)
    } else {
      #expect(
        services.mutations == [
          "unregister:proxyAgent", "register:globalAuthority", "register:proxyAgent",
        ])
    }
    #expect(await proxy.counters().start == 0)
    #expect(await proxy.counters().stop == 0)
    #expect(await subject.serviceBuildUpgradePending)
  }

  @Test(arguments: ["unregister:proxyAgent", "register:globalAuthority", "register:proxyAgent"])
  func orphanedUpgradeMutationFailurePreservesPartialPairWithoutFallback(failedMutation: String)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(
      authorityStatus: .notRegistered, failedMutation: failedMutation)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    #expect(await failureCode(subject, .queryStatus) == .cleanupUnproven)
    let sequence = ["unregister:proxyAgent", "register:globalAuthority", "register:proxyAgent"]
    let failedIndex = try #require(sequence.firstIndex(of: failedMutation))
    #expect(services.mutations == Array(sequence.prefix(failedIndex + 1)))
    #expect(services.status(of: .proxyAgent) == (failedIndex == 0 ? .enabled : .notRegistered))
    #expect(services.status(of: .globalAuthority) == (failedIndex == 2 ? .enabled : .notRegistered))
    #expect(await proxy.counters().ensure == 0)
    #expect(await proxy.counters().start == 0)
    #expect(await subject.serviceBuildUpgradePending)
  }

  @Test func orphanedUpgradeCancellationPreservesAbsenceAndResumesOnANewCall() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(
      cancelAfterProxyUnregister: true, authorityStatus: .notRegistered)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    let cancelled = Task { await failureCode(subject, .queryStatus) }
    #expect(await cancelled.value == .timeout)
    #expect(services.mutations == ["unregister:proxyAgent"])
    #expect(services.status(of: .proxyAgent) == .notRegistered)
    #expect(services.status(of: .globalAuthority) == .notRegistered)
    #expect(await proxy.counters().ensure == 0)
    #expect(try await subject.execute(.queryStatus) == .status(.off))
    #expect(
      services.mutations == [
        "unregister:proxyAgent", "register:globalAuthority", "register:proxyAgent",
      ])
    #expect(try services.inspect().isCurrent)
    #expect(await proxy.counters().start == 0)
  }

  @Test func orphanedUpgradeRechecksOffAfterRegistrationBeforeStarting() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(authorityStatus: .notRegistered)
    let proxy = StartableProxyAgent(
      descriptor: descriptor,
      snapshotSequence: [.off, .off, .proxyActive(configuration: descriptor, sequence: 1)])
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    #expect(await failureCode(subject, .startSystemProxy(request)) == .quarantined)
    #expect(
      services.mutations == [
        "unregister:proxyAgent", "register:globalAuthority", "register:proxyAgent",
      ])
    #expect(await proxy.counters().start == 0)
    #expect(await subject.serviceBuildUpgradePending)
  }

  @Test(arguments: [CurrentAppServiceRuntimeStatus.present, .unobservable])
  func orphanedUpgradeRequiresActualAuthorityAbsence(authority: CurrentAppServiceRuntimeStatus)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(authorityStatus: .notRegistered)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services,
      serviceRuntimeObserver: ServiceUpgradeRuntimeState(authority: authority))
    #expect(
      await failureCode(subject, .queryStatus) == (authority == .present ? .busy : .cleanupUnproven)
    )
    #expect(services.mutations.isEmpty)
    #expect(await proxy.counters().ensure == 0)
    #expect(await proxy.counters().start == 0)
  }

  @Test(arguments: [false, true])
  func orphanedUpgradeRejectsRegistrationChangesAcrossRetirementAwaits(
    authorityAppearsAfterProxyRetirement: Bool
  ) async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(authorityStatus: .notRegistered)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor,
      snapshotHook: { call in
        if authorityAppearsAfterProxyRetirement, call == 3 {
          // The new Authority is registered but has not launched yet. Process
          // absence must not grant automatic permission to unregister it.
          services.setStatus(.enabled, of: .globalAuthority)
        } else if !authorityAppearsAfterProxyRetirement, call == 1 {
          // The initial mixed pair vanished during the first awaited boundary.
          // Do not skip the strict checks and silently continue registration.
          services.setStatus(.notRegistered, of: .proxyAgent)
        }
      })
    let subject = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    #expect(await failureCode(subject, .queryStatus) == .cleanupUnproven)
    #expect(
      services.mutations == (authorityAppearsAfterProxyRetirement ? ["unregister:proxyAgent"] : []))
    #expect(!services.mutations.contains("unregister:globalAuthority"))
    #expect(await proxy.counters().ensure == 0)
    #expect(await proxy.counters().start == 0)
    #expect(await subject.serviceBuildUpgradePending)
  }

  @Test(arguments: [CurrentSystemProxySwitchStatus.enabled, .unobservable])
  func orphanedUpgradeRequiresObservableDisabledSystemProxy(status: CurrentSystemProxySwitchStatus)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(authorityStatus: .notRegistered)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services,
      systemProxySwitchObserver: ServiceUpgradeSystemProxyState(observed: status))
    #expect(
      await failureCode(subject, .queryStatus) == (status == .enabled ? .busy : .cleanupUnproven))
    #expect(services.mutations.isEmpty)
    #expect(await proxy.counters().ensure == 0)
    #expect(await proxy.counters().start == 0)
  }

  @Test(arguments: [false, true])
  func orphanedUpgradeRequiresObservableTunnelAndSettledPreferences(pendingPreference: Bool)
    async throws
  {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(authorityStatus: .notRegistered)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let tunnel = StartableTunnelHost(
      descriptor: descriptor, pendingPreferenceDescriptor: pendingPreference ? descriptor : nil,
      snapshotFailures: pendingPreference ? 0 : 1)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: tunnel,
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    #expect(
      await failureCode(subject, .queryStatus)
        == (pendingPreference ? .cleanupUnproven : .unavailable))
    #expect(services.mutations.isEmpty)
    #expect(await proxy.counters().ensure == 0)
    #expect(await proxy.counters().start == 0)
    #expect(await tunnel.startCalls == 0)
  }

  @Test func cancellationAfterUnregisterRetainsPairAndNextCallResumesFromFreshOff() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture(cancelAfterProxyUnregister: true)
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    let cancelledCall = Task { await failureCode(subject, .queryStatus) }
    #expect(await cancelledCall.value == .timeout)
    #expect(services.status(of: .proxyAgent) == .notRegistered)
    #expect(services.status(of: .globalAuthority) == .enabled)
    #expect(services.mutations == ["unregister:proxyAgent"])
    #expect(await proxy.counters().ensure == 1)
    #expect(try await subject.execute(.queryStatus) == .status(.off))
    #expect(
      services.mutations == [
        "unregister:proxyAgent", "unregister:globalAuthority",
        "register:globalAuthority", "register:proxyAgent",
      ])
    #expect(try services.inspect().isCurrent)
  }

  @Test func cancellationBeforeHandoffDoesNotFallThroughToQuery() async throws {
    let request = try startRequest(tunnelOptions: nil)
    let descriptor = try request.descriptor(slot: .systemProxy)
    let services = ServiceUpgradeFixture()
    let proxy = StartableProxyAgent(descriptor: descriptor)
    let subject = makeCoordinator(
      proxy: proxy, tunnel: StartableTunnelHost(descriptor: descriptor),
      observation: AuthorityOwnershipObservation(state: .off, lease: nil),
      serviceBuildObserver: services, serviceMaintainer: services)
    let cancelledCall = Task {
      withUnsafeCurrentTask { $0?.cancel() }
      do {
        _ = try await subject.queryStatusWithServiceBuildReconciliation()
        Issue.record("Cancelled build reconciliation unexpectedly succeeded")
      } catch let error as NativeBridgeExecutionError {
        #expect(error.responseFailure.code == .timeout)
      } catch {
        Issue.record("Cancellation lost its typed failure: \(error)")
      }
    }
    await cancelledCall.value
    #expect(services.inspectionCount == 0)
    #expect(services.mutations.isEmpty)
    #expect(await proxy.counters().ensure == 0)
  }
}
