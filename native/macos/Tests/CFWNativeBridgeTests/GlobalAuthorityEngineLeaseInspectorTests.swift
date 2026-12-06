import Foundation
import Testing

@testable import CFWNativeBridge
@testable import CFWSharedProtocol

private actor SequencedAuthorityClient: AuthorityClient {
  private var snapshots: [AuthoritySnapshot]
  private let stopDirective: StopDirective?
  private let reconcileReceipt: ReconcileOffReceipt?
  private let cancelError: AuthorityDomainError?
  private(set) var cancelRequests: [(OperationContext, UInt64)] = []
  private(set) var beginRequests: [BeginStopRequest] = []
  private(set) var completeRequests: [CompleteStopRequest] = []
  private(set) var reconcileRequests: [ReconcileOffRequest] = []

  init(
    snapshots: [AuthoritySnapshot],
    stopDirective: StopDirective? = nil,
    reconcileReceipt: ReconcileOffReceipt? = nil,
    cancelError: AuthorityDomainError? = nil
  ) {
    self.snapshots = snapshots
    self.stopDirective = stopDirective
    self.reconcileReceipt = reconcileReceipt
    self.cancelError = cancelError
  }

  func prepare(
    _ request: PrepareStartRequest,
    configuration: SensitiveBytes,
    secrets: SensitiveBytes?
  ) throws -> PreparedStart {
    throw AuthorityDomainError(code: .invalidMessage)
  }

  func cancelPrepared(_ context: OperationContext, revision: UInt64) throws {
    cancelRequests.append((context, revision))
    if let cancelError { throw cancelError }
  }

  func beginStop(_ request: BeginStopRequest) throws -> StopDirective {
    beginRequests.append(request)
    guard let stopDirective else {
      throw AuthorityDomainError(code: .invalidMessage)
    }
    return stopDirective
  }

  func completeStop(_ request: CompleteStopRequest) {
    completeRequests.append(request)
  }

  func reconcileOff(_ request: ReconcileOffRequest) throws -> ReconcileOffReceipt {
    reconcileRequests.append(request)
    guard let reconcileReceipt else {
      throw AuthorityDomainError(code: .invalidMessage)
    }
    return reconcileReceipt
  }

  func snapshot() throws -> AuthoritySnapshot {
    guard !snapshots.isEmpty else {
      throw AuthorityDomainError(code: .invalidMessage)
    }
    if snapshots.count == 1 {
      return snapshots[0]
    }
    return snapshots.removeFirst()
  }

  func counts() -> (cancel: Int, begin: Int, complete: Int, reconcile: Int) {
    (
      cancelRequests.count, beginRequests.count,
      completeRequests.count, reconcileRequests.count
    )
  }

  func lastReconcileRequest() -> ReconcileOffRequest? {
    reconcileRequests.last
  }
}

private struct AuthorityLeaseFixture {
  let operation: OperationContext
  let leaseID: AuthorityIdentifier
  let cursor: ReplayCursor
  let descriptor: ConfigurationDescriptor

  init(slot: ConfigurationSlot = .systemProxy) throws {
    let installationID = try #require(
      UUID(uuidString: "11111111-1111-4111-8111-111111111111"))
    let config = try SHA256Digest(hex: String(repeating: "11", count: 32))
    let identity = try SHA256Digest(hex: String(repeating: "22", count: 32))
    operation = try OperationContext(
      operationID: AuthorityIdentifier(UUID()),
      root: RootContext(
        installationID: AuthorityIdentifier(installationID),
        epoch: 2,
        generation: 7),
      mode: slot.authorityMode,
      configSHA256: config,
      identitySHA256: identity,
      ownerUID: 501,
      authorityRevision: 10)
    leaseID = AuthorityIdentifier(UUID())
    cursor = try ReplayCursor(
      installationID: AuthorityIdentifier(installationID),
      acceptedEpoch: 2,
      acceptedGeneration: 7,
      revision: 14,
      previousRecordSHA256: SHA256Digest(hex: String(repeating: "33", count: 32)))
    descriptor = try ConfigurationDescriptor(
      slot: slot,
      tunnelOptions: nil,
      credentialAudience: CredentialAudience(
        profileID: installationID,
        profileDigest: SHA256Digest(hex: String(repeating: "ab", count: 32))),
      installationID: installationID,
      epoch: 2,
      generation: 7,
      byteCount: 2,
      sha256: config,
      identitySHA256: identity)
  }

  func snapshot(
    state: AuthorityState,
    revision: UInt64,
    leaseState: AuthorityLeaseState? = nil,
    cursor: ReplayCursor? = nil
  ) throws -> AuthoritySnapshot {
    let lease = try leaseState.map {
      try LeaseView(
        leaseID: leaseID,
        operation: operation,
        state: $0,
        expiryMonotonic: 20_000)
    }
    return try AuthoritySnapshot(
      protocolVersion: AuthorityProtocolVersion(),
      state: state,
      revision: revision,
      replayCursor: cursor,
      leaseView: lease,
      lastFailure: nil,
      consoleUID: 501)
  }

  func cursor(revision: UInt64) throws -> ReplayCursor {
    try ReplayCursor(
      installationID: operation.root.installationID,
      acceptedEpoch: operation.root.epoch,
      acceptedGeneration: operation.root.generation,
      revision: revision,
      previousRecordSHA256: cursor.previousRecordSHA256)
  }
}

@Suite(.serialized)
struct GlobalAuthorityEngineLeaseInspectorTests {
  /// A stop's generation is completed by Off at that generation, and passed
  /// once the replay cursor moved beyond it or to another installation, which
  /// it does only through a start prepared from a proven Off. One snapshot
  /// decides, and nothing is mutated.
  @Test func stopResolutionReadsOneSnapshotOfTheStopsGeneration() async throws {
    let fixture = try AuthorityLeaseFixture()
    let context = try EngineCommandContext(
      installationID: fixture.operation.root.installationID.rawValue,
      configEpoch: fixture.operation.root.epoch, generation: fixture.operation.root.generation)
    func cursor(epoch: UInt64, generation: UInt64, installation: AuthorityIdentifier? = nil)
      throws -> ReplayCursor
    {
      try ReplayCursor(
        installationID: installation ?? fixture.cursor.installationID, acceptedEpoch: epoch,
        acceptedGeneration: generation, revision: 20,
        previousRecordSHA256: fixture.cursor.previousRecordSHA256)
    }
    let epoch = fixture.operation.root.epoch
    let generation = fixture.operation.root.generation
    let later = try cursor(epoch: epoch, generation: generation + 1)
    let otherInstallation = AuthorityIdentifier(UUID())
    let otherUsersFirst = try cursor(epoch: 1, generation: 1, installation: otherInstallation)
    let otherUsersLease = try LeaseView(
      leaseID: AuthorityIdentifier(UUID()),
      operation: OperationContext(
        operationID: AuthorityIdentifier(UUID()),
        root: RootContext(installationID: otherInstallation, epoch: 1, generation: 1),
        mode: fixture.operation.mode, configSHA256: fixture.operation.configSHA256,
        identitySHA256: fixture.operation.identitySHA256, ownerUID: 501,
        authorityRevision: 19),
      state: .active, expiryMonotonic: 20_000)
    let table: [(String, AuthoritySnapshot, NativeStopResolution)] = [
      (
        "Off at the stop's generation",
        try fixture.snapshot(state: .off, revision: 14, cursor: fixture.cursor(revision: 14)),
        .completed
      ),
      ("Off past it", try fixture.snapshot(state: .off, revision: 20, cursor: later), .superseded),
      (
        "Recovering past it", try fixture.snapshot(state: .recovering, revision: 20, cursor: later),
        .superseded
      ),
      (
        "a later epoch with a smaller generation",
        try fixture.snapshot(
          state: .off, revision: 20, cursor: cursor(epoch: epoch + 1, generation: 1)), .superseded
      ),
      (
        "Off before it",
        try fixture.snapshot(
          state: .off, revision: 20, cursor: cursor(epoch: epoch, generation: generation - 1)),
        .unresolved
      ),
      (
        "an earlier epoch with a larger generation",
        try fixture.snapshot(
          state: .off, revision: 20, cursor: cursor(epoch: epoch - 1, generation: generation + 5)),
        .unresolved
      ),
      (
        "another installation",
        try fixture.snapshot(
          state: .off, revision: 20,
          cursor: cursor(
            epoch: epoch, generation: generation + 1, installation: otherInstallation)),
        .superseded
      ),
      (
        "Off at the stop's epoch and generation of another installation",
        try fixture.snapshot(
          state: .off, revision: 20,
          cursor: cursor(epoch: epoch, generation: generation, installation: otherInstallation)),
        .superseded
      ),
      (
        "another user's first start, below the stop's tuple",
        try fixture.snapshot(state: .off, revision: 20, cursor: otherUsersFirst), .superseded
      ),
      (
        "Recovering at another installation's cursor",
        try fixture.snapshot(state: .recovering, revision: 20, cursor: otherUsersFirst),
        .superseded
      ),
      (
        "quarantined at another installation's cursor",
        try fixture.snapshot(state: .quarantined, revision: 20, cursor: otherUsersFirst),
        .superseded
      ),
      (
        "another installation's lease",
        try AuthoritySnapshot(
          protocolVersion: AuthorityProtocolVersion(), state: .active, revision: 20,
          replayCursor: otherUsersFirst, leaseView: otherUsersLease, lastFailure: nil,
          consoleUID: 501),
        .superseded
      ),
      (
        "a lease of the stop's generation behind another installation's cursor",
        try fixture.snapshot(
          state: .stopping, revision: 20, leaseState: .stopping, cursor: otherUsersFirst),
        .unresolved
      ),
      (
        "Off at the stop's generation of an earlier epoch",
        try fixture.snapshot(
          state: .off, revision: 20, cursor: cursor(epoch: epoch - 1, generation: generation)),
        .unresolved
      ),
      ("no cursor", try fixture.snapshot(state: .off, revision: 14), .unresolved),
      (
        "the stop's own lease",
        try fixture.snapshot(
          state: .active, revision: 14, leaseState: .active, cursor: fixture.cursor), .unresolved
      ),
      (
        "Recovering at the stop's generation",
        try fixture.snapshot(state: .recovering, revision: 14, cursor: fixture.cursor), .unresolved
      ),
      (
        "a lease of the stop's generation behind a later cursor",
        try fixture.snapshot(state: .stopping, revision: 20, leaseState: .stopping, cursor: later),
        .unresolved
      ),
    ]
    for (name, snapshot, expected) in table {
      let authority = SequencedAuthorityClient(snapshots: [snapshot])
      let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)
      #expect(try await inspector.stopResolution(context) == expected, "\(name)")
      #expect(await authority.counts() == (cancel: 0, begin: 0, complete: 0, reconcile: 0))
    }
  }

  @Test(arguments: [ConfigurationSlot.localProxy, .systemProxy])
  func stopRejectsMismatchedModeGenerationAndDigestsBeforeAuthorityMutation(slot: ConfigurationSlot)
    async throws
  {
    let fixture = try AuthorityLeaseFixture(slot: slot)
    let snapshot = try fixture.snapshot(
      state: .active, revision: 14, leaseState: .active, cursor: fixture.cursor)
    let authority = SequencedAuthorityClient(snapshots: [snapshot])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)
    let original = fixture.descriptor
    for changed in ["mode", "generation", "content", "identity"] {
      let wrongMode: ConfigurationSlot = slot == .localProxy ? .systemProxy : .localProxy
      let descriptor = try ConfigurationDescriptor(
        slot: changed == "mode" ? wrongMode : slot, tunnelOptions: nil,
        credentialAudience: original.credentialAudience, installationID: original.installationID,
        epoch: original.epoch,
        generation: changed == "generation" ? original.generation + 1 : original.generation,
        byteCount: original.byteCount,
        sha256: changed == "content"
          ? SHA256Digest(hex: String(repeating: "44", count: 32)) : original.sha256,
        identitySHA256: changed == "identity"
          ? SHA256Digest(hex: String(repeating: "55", count: 32)) : original.identitySHA256)
      await #expect(throws: AuthorityDomainError(code: .staleOperation)) {
        try await inspector.beginStop(for: descriptor)
      }
    }
    #expect(await authority.counts().begin == 0)
  }

  @Test func exactPreparedCancellationCommitsOffBeforeReportingCleanup() async throws {
    let fixture = try AuthorityLeaseFixture()
    let preparing = try fixture.snapshot(
      state: .preparing,
      revision: 11,
      leaseState: .prepared,
      cursor: try fixture.cursor(revision: 11))
    let off = try fixture.snapshot(
      state: .off,
      revision: 13,
      cursor: try fixture.cursor(revision: 13))
    let authority = SequencedAuthorityClient(snapshots: [preparing, off])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    #expect(try await inspector.cancelPreparedStart(for: fixture.descriptor))
    #expect(await authority.counts().cancel == 1)
    let request = try #require(await authority.cancelRequests.last)
    #expect(request.0 == fixture.operation)
    #expect(request.1 == 11)
  }

  @Test func lostCancellationReplyIsSuccessOnlyAfterFreshExactOffProof() async throws {
    let fixture = try AuthorityLeaseFixture()
    let preparing = try fixture.snapshot(
      state: .preparing,
      revision: 11,
      leaseState: .prepared,
      cursor: try fixture.cursor(revision: 11))
    let off = try fixture.snapshot(
      state: .off,
      revision: 13,
      cursor: try fixture.cursor(revision: 13))
    let authority = SequencedAuthorityClient(
      snapshots: [preparing, off],
      cancelError: AuthorityDomainError(code: .globalAuthorityInterrupted))
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    #expect(try await inspector.cancelPreparedStart(for: fixture.descriptor))
    #expect(await authority.counts().cancel == 1)
  }

  @Test func redeemWinningCancellationRaceRequiresTheExactStopPath() async throws {
    let fixture = try AuthorityLeaseFixture()
    let preparing = try fixture.snapshot(
      state: .preparing,
      revision: 11,
      leaseState: .prepared,
      cursor: try fixture.cursor(revision: 11))
    let starting = try fixture.snapshot(
      state: .starting,
      revision: 12,
      leaseState: .starting,
      cursor: try fixture.cursor(revision: 12))
    let authority = SequencedAuthorityClient(
      snapshots: [preparing, starting],
      cancelError: AuthorityDomainError(code: .staleOperation))
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    #expect(try await !inspector.cancelPreparedStart(for: fixture.descriptor))
    #expect(await authority.counts().cancel == 1)
  }

  /// A cursor past the failed start shows that its preparation ended through a
  /// proven Off, so nothing of it can start any more and nothing is cancelled.
  @Test func cancellationOfAStartTheAuthorityPassedIsDone() async throws {
    let fixture = try AuthorityLeaseFixture()
    let newerCursor = try ReplayCursor(
      installationID: fixture.cursor.installationID,
      acceptedEpoch: fixture.descriptor.epoch,
      acceptedGeneration: fixture.descriptor.generation + 1,
      revision: fixture.cursor.revision + 1,
      previousRecordSHA256: fixture.cursor.previousRecordSHA256)
    let laterLease = try LeaseView(
      leaseID: AuthorityIdentifier(UUID()),
      operation: OperationContext(
        operationID: AuthorityIdentifier(UUID()),
        root: RootContext(
          installationID: fixture.operation.root.installationID,
          epoch: fixture.descriptor.epoch, generation: fixture.descriptor.generation + 1),
        mode: fixture.operation.mode, configSHA256: fixture.operation.configSHA256,
        identitySHA256: fixture.operation.identitySHA256, ownerUID: 501,
        authorityRevision: newerCursor.revision),
      state: .active, expiryMonotonic: 20_000)
    // Whatever the Authority holds past the start belongs to a later one.
    for passed in [
      try fixture.snapshot(state: .off, revision: newerCursor.revision, cursor: newerCursor),
      try AuthoritySnapshot(
        protocolVersion: AuthorityProtocolVersion(), state: .active,
        revision: newerCursor.revision + 1, replayCursor: newerCursor, leaseView: laterLease,
        lastFailure: nil, consoleUID: 501),
      try fixture.snapshot(
        state: .quarantined, revision: newerCursor.revision + 1, cursor: newerCursor),
    ] {
      let authority = SequencedAuthorityClient(snapshots: [passed])
      let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)
      #expect(try await inspector.cancelPreparedStart(for: fixture.descriptor), "\(passed.state)")
      #expect(await authority.counts().cancel == 0, "\(passed.state)")
    }
  }

  /// A later start can pass the cancelled start before the confirming read,
  /// which still shows that nothing of the cancelled start can start.
  @Test func aCancelledStartALaterStartPassedIsDone() async throws {
    let fixture = try AuthorityLeaseFixture()
    let newerCursor = try ReplayCursor(
      installationID: fixture.cursor.installationID,
      acceptedEpoch: fixture.descriptor.epoch,
      acceptedGeneration: fixture.descriptor.generation + 1,
      revision: fixture.cursor.revision + 2,
      previousRecordSHA256: fixture.cursor.previousRecordSHA256)
    let authority = SequencedAuthorityClient(snapshots: [
      try fixture.snapshot(
        state: .preparing, revision: 14, leaseState: .prepared, cursor: fixture.cursor),
      try fixture.snapshot(state: .off, revision: newerCursor.revision, cursor: newerCursor),
    ])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    #expect(try await inspector.cancelPreparedStart(for: fixture.descriptor))
    #expect(await authority.counts().cancel == 1)
  }

  /// A cursor of another installation shows that its start came from a proven
  /// Off after this start's preparation, if there was one, so nothing of this
  /// start can start and nothing is cancelled, whatever that installation's
  /// tuple.
  @Test(arguments: [AuthorityState.off, .recovering, .quarantined])
  func cancellationOfAStartAnotherInstallationFollowedIsDone(state: AuthorityState)
    async throws
  {
    let fixture = try AuthorityLeaseFixture()
    let otherUsers = try ReplayCursor(
      installationID: AuthorityIdentifier(UUID()), acceptedEpoch: 1, acceptedGeneration: 1,
      revision: fixture.cursor.revision + 1,
      previousRecordSHA256: fixture.cursor.previousRecordSHA256)
    let authority = SequencedAuthorityClient(
      snapshots: [
        try fixture.snapshot(state: state, revision: otherUsers.revision, cursor: otherUsers)
      ])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)
    #expect(try await inspector.cancelPreparedStart(for: fixture.descriptor))
    #expect(await authority.counts().cancel == 0)
  }

  /// Another installation can start between the cancellation and its
  /// confirming read, which still shows that nothing of the cancelled start can
  /// start.
  @Test func aCancelledStartAnotherInstallationFollowedIsDone() async throws {
    let fixture = try AuthorityLeaseFixture()
    let otherUsers = try ReplayCursor(
      installationID: AuthorityIdentifier(UUID()), acceptedEpoch: 1, acceptedGeneration: 1,
      revision: fixture.cursor.revision + 2,
      previousRecordSHA256: fixture.cursor.previousRecordSHA256)
    let authority = SequencedAuthorityClient(snapshots: [
      try fixture.snapshot(
        state: .preparing, revision: 14, leaseState: .prepared, cursor: fixture.cursor),
      try fixture.snapshot(state: .off, revision: otherUsers.revision, cursor: otherUsers),
    ])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    #expect(try await inspector.cancelPreparedStart(for: fixture.descriptor))
    #expect(await authority.counts().cancel == 1)
  }

  /// A lost completion reply is success only at the stop's own cursor: Off at
  /// another installation's cursor completes nothing.
  @Test func completingAStopAnotherInstallationFollowedCompletesNothing() async throws {
    let fixture = try AuthorityLeaseFixture()
    let otherUsers = try ReplayCursor(
      installationID: AuthorityIdentifier(UUID()), acceptedEpoch: fixture.operation.root.epoch,
      acceptedGeneration: fixture.operation.root.generation,
      revision: fixture.cursor.revision + 2,
      previousRecordSHA256: fixture.cursor.previousRecordSHA256)
    let authority = SequencedAuthorityClient(snapshots: [
      try fixture.snapshot(state: .off, revision: otherUsers.revision, cursor: otherUsers)
    ])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)
    await #expect(throws: AuthorityDomainError(code: .cleanupUnproven)) {
      try await inspector.completeStop(
        NativeAuthorityStopContext(operation: fixture.operation, leaseID: fixture.leaseID))
    }
    #expect(await authority.counts() == (cancel: 0, begin: 0, complete: 0, reconcile: 0))
  }

  @Test func recoversExactStoppingLeaseContextWithoutProjectingOwnerProof()
    async throws
  {
    let fixture = try AuthorityLeaseFixture()
    let snapshot = try fixture.snapshot(
      state: .stopping,
      revision: 14,
      leaseState: .stopping,
      cursor: fixture.cursor)
    let authority = SequencedAuthorityClient(snapshots: [snapshot])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    let recovered = try #require(try await inspector.recoverStoppingLease())
    #expect(recovered.owner == .systemProxy)
    #expect(recovered.commandContext.installationID == fixture.descriptor.installationID)
    #expect(recovered.commandContext.configEpoch == fixture.descriptor.epoch)
    #expect(recovered.commandContext.generation == fixture.descriptor.generation)
    #expect(recovered.authorityContext.operation == fixture.operation)
    #expect(recovered.authorityContext.leaseID == fixture.leaseID)
    #expect(await authority.counts().complete == 0)
  }

  @Test(arguments: [ConfigurationSlot.localProxy, .systemProxy])
  func repeatedBeginStopAcceptsTheExistingStoppingRevision(slot: ConfigurationSlot) async throws {
    let fixture = try AuthorityLeaseFixture(slot: slot)
    let snapshot = try fixture.snapshot(
      state: .stopping,
      revision: 14,
      leaseState: .stopping,
      cursor: fixture.cursor)
    let directive = try StopDirective(
      operation: fixture.operation,
      leaseID: fixture.leaseID,
      deadlineMonotonic: 30_000,
      revision: 14)
    let authority = SequencedAuthorityClient(
      snapshots: [snapshot],
      stopDirective: directive)
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    let context = try await inspector.beginStop(for: fixture.descriptor)
    #expect(context.operation == fixture.operation)
    #expect(context.leaseID == fixture.leaseID)
    #expect(await authority.counts().begin == 1)
  }

  @Test func freshBeginStopRejectsAnUnadvancedAcknowledgement() async throws {
    let fixture = try AuthorityLeaseFixture()
    let snapshot = try fixture.snapshot(
      state: .active,
      revision: 14,
      leaseState: .active,
      cursor: fixture.cursor)
    let directive = try StopDirective(
      operation: fixture.operation,
      leaseID: fixture.leaseID,
      deadlineMonotonic: 30_000,
      revision: 14)
    let authority = SequencedAuthorityClient(
      snapshots: [snapshot],
      stopDirective: directive)
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    await #expect(throws: AuthorityDomainError(code: .staleOperation)) {
      _ = try await inspector.beginStop(for: fixture.descriptor)
    }
    #expect(await authority.counts().begin == 1)
  }

  @Test func lostCompleteReplyIsIdempotentOnlyForTheExactOffReplayGeneration()
    async throws
  {
    let fixture = try AuthorityLeaseFixture()
    let off = try fixture.snapshot(
      state: .off,
      revision: 15,
      cursor: fixture.cursor)
    let authority = SequencedAuthorityClient(snapshots: [off])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    try await inspector.completeStop(
      NativeAuthorityStopContext(
        operation: fixture.operation,
        leaseID: fixture.leaseID))
    #expect(await authority.counts().complete == 0)
  }

  /// Recovering holds no lease: neither a restarted Authority nor one whose
  /// quarantined owner ended has a stop to order or complete, or a preparation
  /// left to cancel. Only reconciliation, after the Host proved Off, leaves it.
  @Test func recoveringAuthorityHoldsNoLeaseToStopOrCancel() async throws {
    let fixture = try AuthorityLeaseFixture()
    let recovering = try fixture.snapshot(state: .recovering, revision: 14, cursor: fixture.cursor)
    let authority = SequencedAuthorityClient(snapshots: [recovering])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    #expect(try await inspector.recoverStoppingLease() == nil)
    await #expect(throws: AuthorityDomainError(code: .globalAuthorityRecovering)) {
      _ = try await inspector.beginStop(for: fixture.descriptor)
    }
    await #expect(throws: AuthorityDomainError(code: .globalAuthorityRecovering)) {
      try await inspector.completeStop(
        NativeAuthorityStopContext(operation: fixture.operation, leaseID: fixture.leaseID))
    }
    #expect(try await inspector.cancelPreparedStart(for: fixture.descriptor))
    #expect(await authority.counts() == (cancel: 0, begin: 0, complete: 0, reconcile: 0))
  }

  @Test func recoveringCancellationOfAStartTheAuthorityPassedIsDone() async throws {
    let fixture = try AuthorityLeaseFixture()
    let newerCursor = try ReplayCursor(
      installationID: fixture.cursor.installationID,
      acceptedEpoch: fixture.descriptor.epoch,
      acceptedGeneration: fixture.descriptor.generation + 1,
      revision: fixture.cursor.revision + 1,
      previousRecordSHA256: fixture.cursor.previousRecordSHA256)
    let recovering = try fixture.snapshot(
      state: .recovering, revision: newerCursor.revision, cursor: newerCursor)
    let authority = SequencedAuthorityClient(snapshots: [recovering])
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    #expect(try await inspector.cancelPreparedStart(for: fixture.descriptor))
    #expect(await authority.counts().cancel == 0)
  }

  @Test func restartReconciliationBindsExactCursorAndOwnerOffEvidence() async throws {
    let fixture = try AuthorityLeaseFixture()
    let recovering = try fixture.snapshot(
      state: .recovering,
      revision: 14,
      cursor: fixture.cursor)
    let reconciled = try fixture.snapshot(
      state: .off,
      revision: 15,
      cursor: fixture.cursor)
    let receipt = try ReconcileOffReceipt(
      revision: 15,
      replayCursor: fixture.cursor)
    let authority = SequencedAuthorityClient(
      snapshots: [recovering, reconciled],
      reconcileReceipt: receipt)
    let inspector = GlobalAuthorityEngineLeaseInspector(authority: authority)

    let observation = try await inspector.reconcileOff(managedTunnel: .disconnected)
    #expect(observation == AuthorityOwnershipObservation(state: .off, lease: nil))
    let request = try #require(await authority.lastReconcileRequest())
    #expect(request.expectedRevision == 14)
    #expect(request.replayCursor == fixture.cursor)
    #expect(request.proxy.ownershipCleared)
    #expect(request.proxy.listenerClosed)
    #expect(request.proxy.effectiveSystemConfigurationRestored)
    #expect(request.provider.ownershipCleared)
    #expect(request.provider.libboxStopped)
    #expect(request.provider.packetPumpClosed)
    #expect(request.managedTunnel == .disconnected)
  }
}
