import CFWSharedProtocol
import Foundation
import Testing

@testable import CFWGlobalAuthority

private let reducerConfigDigest = try! SHA256Digest(hex: String(repeating: "a", count: 64))
private let reducerIdentityDigest = try! SHA256Digest(hex: String(repeating: "b", count: 64))
private let reducerNonce = try! SHA256Digest(hex: String(repeating: "c", count: 64))
private let otherReducerNonce = try! SHA256Digest(hex: String(repeating: "d", count: 64))
private let reducerRecordDigest = try! SHA256Digest(hex: String(repeating: "e", count: 64))

private struct PrepareFixture {
  let input: AuthorityPrepareInput
  var operation: OperationContext { input.request.operation }
  var leaseID: AuthorityIdentifier { input.leaseID }
}

private func prepareFixture(
  installationID: AuthorityIdentifier, epoch: UInt64, generation: UInt64,
  revision: UInt64, mode: AuthorityMode = .systemProxy,
  ownerUID: UInt32 = 501
) throws -> PrepareFixture {
  let operation = try OperationContext(
    operationID: AuthorityIdentifier(UUID()),
    root: RootContext(
      installationID: installationID, epoch: epoch, generation: generation),
    mode: mode, configSHA256: reducerConfigDigest,
    identitySHA256: reducerIdentityDigest, ownerUID: ownerUID,
    authorityRevision: revision)
  let descriptor = try AuthorityConfigurationDescriptor(
    byteCount: 3, configSHA256: reducerConfigDigest,
    identitySHA256: reducerIdentityDigest,
    credentialAudience: CredentialAudience(
      profileID: UUID(), profileDigest: reducerIdentityDigest),
    credentialSlots: [],
    tunnelOptions: mode == .tunnel ? TunnelNetworkOptions(ipv6Enabled: true) : nil)
  let request = try PrepareStartRequest(
    operation: operation, expectedRevision: revision, configuration: descriptor)
  return PrepareFixture(
    input: AuthorityPrepareInput(
      request: request, leaseID: AuthorityIdentifier(UUID()),
      ownerConnectionNonce: reducerNonce, issuedMonotonic: 1_000,
      expiryMonotonic: 11_000, retainsSecretBuffer: mode == .tunnel))
}
private func authorityErrorCode(_ body: () throws -> Void) -> AuthorityErrorCode? {
  do {
    try body()
    return nil
  } catch let error as AuthorityDomainError {
    return error.code
  } catch {
    return nil
  }
}

private func exactOffProof() -> GlobalOffProof {
  GlobalOffProof(
    leaseReleased: true, capabilityOrTicketCleared: true,
    secretBufferCleared: true, ownerEndpointCleared: true,
    cleanup: .reconciledBoth(
      proxyListenerClosed: true, systemConfigurationRestored: true,
      providerLibboxStopped: true, packetPumpClosed: true),
    managedTunnel: .disconnected)
}

private func binding(
  _ fixture: PrepareFixture, ownerUID: UInt32 = 501,
  nonce: SHA256Digest = reducerNonce
) -> AuthorityOwnerBinding {
  AuthorityOwnerBinding(
    operation: fixture.operation, leaseID: fixture.leaseID,
    leaseOwnerUID: ownerUID, connectionNonce: nonce,
    role: fixture.operation.mode == .tunnel ? .provider : .proxyAgent,
    mode: fixture.operation.mode)
}

private func readyAttestation(_ fixture: PrepareFixture) throws -> ReadyAttestation {
  try ReadyAttestation(
    operation: fixture.operation, leaseID: fixture.leaseID,
    runtimeDigest: reducerIdentityDigest,
    ownerRole: fixture.operation.mode == .tunnel ? .provider : .proxyAgent,
    readyFlags: .all,
    packetPumpLimits: fixture.operation.mode == .tunnel
      ? PacketPumpLimits(
        maximumQueuedPackets: 16, maximumQueuedBytes: 65_536,
        maximumPacketBytes: 1_500, maximumReadBatch: 8)
      : nil,
    monotonicTimestamp: 2_000)
}

private func stoppedAttestation(_ fixture: PrepareFixture) throws -> StoppedAttestation {
  try StoppedAttestation(
    operation: fixture.operation, leaseID: fixture.leaseID,
    libboxStopped: true, transportClosed: true, osRestored: true,
    monotonicTimestamp: 3_000)
}

@Test func prepareCASConsumesTheTupleOfTheCursorsInstallation() throws {
  let installation = AuthorityIdentifier(UUID())
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  let first = try prepareFixture(
    installationID: installation, epoch: 1, generation: 1,
    revision: reducer.revision)

  let authorization = try reducer.prepare(first.input)
  #expect(authorization.committedRevision == 2)
  #expect(reducer.state == .preparing)
  #expect(reducer.lease?.operation == first.operation)
  #expect(reducer.replayCursor?.acceptedGeneration == 1)
  #expect(reducer.lastMutation == .prepare)

  let concurrent = try prepareFixture(
    installationID: installation, epoch: 1, generation: 2,
    revision: reducer.revision)
  #expect(
    authorityErrorCode { try reducer.prepare(concurrent.input) }
      == .globalLeaseConflict)
  #expect(reducer.revision == 2)

  try reducer.abortPrepared(operation: first.operation, expectedRevision: 2)
  #expect(
    try reducer.applyOffProof(exactOffProof(), expectedRevision: 3)
      == .off(revision: 4))

  let consumed = try prepareFixture(
    installationID: installation, epoch: 1, generation: 1,
    revision: reducer.revision)
  #expect(
    authorityErrorCode { try reducer.prepare(consumed.input) }
      == .replayRejected)
  #expect(reducer.revision == 4)

  let newer = try prepareFixture(
    installationID: installation, epoch: 1, generation: 2,
    revision: reducer.revision)
  try reducer.prepare(newer.input)
  #expect(reducer.replayCursor?.acceptedGeneration == 2)
  #expect(reducer.lastMutation == .prepare)
}
/// Another macOS user's app has its own installation. Once the first
/// installation's lease ended with a proven Off, that app starts.
@Test func anotherInstallationStartsOnceTheNetworkIsProvenOff() throws {
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  let first = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 7,
    revision: reducer.revision)
  try reducer.prepare(first.input)
  try reducer.abortPrepared(operation: first.operation, expectedRevision: reducer.revision)
  #expect(
    try reducer.applyOffProof(exactOffProof(), expectedRevision: reducer.revision)
      == .off(revision: 4))

  let secondUser = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1,
    revision: reducer.revision, ownerUID: 502)
  try reducer.prepare(secondUser.input)
  #expect(reducer.state == .preparing)
  #expect(reducer.revision == 5)
  #expect(reducer.lastMutation == .prepare)
  #expect(reducer.lease?.operation == secondUser.operation)
  #expect(reducer.installationID == secondUser.operation.root.installationID)
  #expect(reducer.replayCursor?.installationID == secondUser.operation.root.installationID)
  #expect(reducer.replayCursor?.acceptedEpoch == 1)
  #expect(reducer.replayCursor?.acceptedGeneration == 1)
  #expect(reducer.replayCursor?.revision == 5)
}

/// Prepares `generation` of `installation` from Off and cancels it back to Off,
/// as a start whose owner never came does.
private func startAndCancel(
  _ reducer: inout GlobalAuthorityReducer, installation: AuthorityIdentifier,
  generation: UInt64
) throws {
  let fixture = try prepareFixture(
    installationID: installation, epoch: 1, generation: generation,
    revision: reducer.revision)
  try reducer.prepare(fixture.input)
  try reducer.abortPrepared(operation: fixture.operation, expectedRevision: reducer.revision)
  guard case .off = try reducer.applyOffProof(exactOffProof(), expectedRevision: reducer.revision)
  else { throw AuthorityDomainError(code: .cleanupUnproven) }
}

/// Another installation's tuple is not compared with the cursor's, whatever it
/// is, but its prepare still needs the current revision.
@Test func aSwitchIgnoresThePreviousInstallationsTupleButNotTheRevision() throws {
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  try startAndCancel(&reducer, installation: AuthorityIdentifier(UUID()), generation: 7)
  #expect(reducer.revision == 4)
  let unchanged = reducer

  let other = AuthorityIdentifier(UUID())
  let stale = try prepareFixture(installationID: other, epoch: 1, generation: 7, revision: 3)
  #expect(authorityErrorCode { try reducer.prepare(stale.input) } == .staleOperation)
  #expect(reducer == unchanged)

  let sameTuple = try prepareFixture(installationID: other, epoch: 1, generation: 7, revision: 4)
  try reducer.prepare(sameTuple.input)
  #expect(reducer.replayCursor?.installationID == other)
  #expect(reducer.replayCursor?.acceptedGeneration == 7)
  #expect(reducer.revision == 5)
}

/// The installation the cursor names still needs a newer tuple after a switch.
@Test func theCursorsInstallationStillNeedsANewerTuple() throws {
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  try startAndCancel(&reducer, installation: AuthorityIdentifier(UUID()), generation: 7)
  let other = AuthorityIdentifier(UUID())
  try startAndCancel(&reducer, installation: other, generation: 1)
  #expect(reducer.revision == 7)
  let unchanged = reducer

  let consumed = try prepareFixture(
    installationID: other, epoch: 1, generation: 1, revision: reducer.revision)
  #expect(authorityErrorCode { try reducer.prepare(consumed.input) } == .replayRejected)
  #expect(reducer == unchanged)

  let newer = try prepareFixture(
    installationID: other, epoch: 1, generation: 2, revision: reducer.revision)
  try reducer.prepare(newer.input)
  #expect(reducer.revision == 8)
  #expect(reducer.replayCursor?.acceptedGeneration == 2)
}

/// An installation that returns after another one started is checked only
/// against the cursor it finds: the Authority keeps no earlier installation's
/// generations, so a tuple it used before that other start is admitted again.
@Test func aReturningInstallationIsCheckedOnlyAgainstTheCursorItFinds() throws {
  let first = AuthorityIdentifier(UUID())
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  try startAndCancel(&reducer, installation: first, generation: 7)
  try startAndCancel(&reducer, installation: AuthorityIdentifier(UUID()), generation: 1)
  let afterTheOtherStart = reducer

  let reused = try prepareFixture(
    installationID: first, epoch: 1, generation: 7, revision: reducer.revision)
  try reducer.prepare(reused.input)
  #expect(reducer.replayCursor?.installationID == first)
  #expect(reducer.replayCursor?.acceptedGeneration == 7)

  reducer = afterTheOtherStart
  try startAndCancel(&reducer, installation: first, generation: 8)
  for generation: UInt64 in [8, 7] {
    let behind = try prepareFixture(
      installationID: first, epoch: 1, generation: generation, revision: reducer.revision)
    #expect(authorityErrorCode { try reducer.prepare(behind.input) } == .replayRejected)
  }
  let next = try prepareFixture(
    installationID: first, epoch: 1, generation: 9, revision: reducer.revision)
  try reducer.prepare(next.input)
  #expect(reducer.replayCursor?.acceptedGeneration == 9)
}

/// Another installation waits like any start for a proven Off, and starts once
/// a Recovering or quarantined Authority proved it.
@Test func anotherInstallationWaitsWhileTheMachineIsNotOff() throws {
  func blocked(_ reducer: GlobalAuthorityReducer, _ expected: AuthorityErrorCode) throws {
    var attempt = reducer
    let other = try prepareFixture(
      installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1,
      revision: reducer.revision, ownerUID: 502)
    #expect(authorityErrorCode { try attempt.prepare(other.input) } == expected)
    #expect(attempt == reducer)
  }
  func admitted(_ reducer: GlobalAuthorityReducer) throws {
    var attempt = reducer
    let other = try prepareFixture(
      installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1,
      revision: reducer.revision, ownerUID: 502)
    try attempt.prepare(other.input)
    #expect(attempt.replayCursor?.installationID == other.operation.root.installationID)
  }

  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  let first = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 7, revision: 1)
  try reducer.prepare(first.input)
  try blocked(reducer, .globalLeaseConflict)
  try reducer.bindOwner(binding(first))
  try blocked(reducer, .globalLeaseConflict)
  try reducer.attestReady(readyAttestation(first), ownerUID: 501, connectionNonce: reducerNonce)
  try blocked(reducer, .globalLeaseConflict)
  try reducer.beginStop(
    BeginStopRequest(
      operation: first.operation, leaseID: first.leaseID, expectedRevision: reducer.revision))
  try blocked(reducer, .globalLeaseConflict)

  let ambiguous = GlobalOffProof(
    leaseReleased: true, capabilityOrTicketCleared: true, secretBufferCleared: true,
    ownerEndpointCleared: true, cleanup: .unknown, managedTunnel: .unknown)
  var quarantined = reducer
  #expect(
    try quarantined.applyOffProof(ambiguous, expectedRevision: quarantined.revision)
      == .quarantined(revision: reducer.revision + 1))
  try blocked(quarantined, .quarantined)
  #expect(
    try quarantined.applyOffProof(exactOffProof(), expectedRevision: quarantined.revision)
      == .off(revision: reducer.revision + 2))
  try admitted(quarantined)

  var recovering = try GlobalAuthorityReducer.recovering(
    revision: reducer.revision, replayCursor: reducer.replayCursor)
  try blocked(recovering, .globalAuthorityRecovering)
  #expect(
    try recovering.applyOffProof(exactOffProof(), expectedRevision: recovering.revision)
      == .off(revision: reducer.revision + 1))
  try admitted(recovering)
}

/// The genesis record names the installation that first asked to start, which
/// binds nothing: another installation starts from it.
@Test func aGenesisRecordAdmitsAnotherInstallation() throws {
  let first = AuthorityIdentifier(UUID())
  var reducer = try GlobalAuthorityReducer.genesisOff(installationID: first)
  #expect(reducer.installationID == first)
  let other = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1, revision: 1,
    ownerUID: 502)
  try reducer.prepare(other.input)
  #expect(reducer.revision == 2)
  #expect(reducer.installationID == other.operation.root.installationID)
  #expect(reducer.replayCursor?.installationID == other.operation.root.installationID)
}

/// Two installations that read the same Off race for one revision: the first
/// prepare moves it, and the other's is stale, not a replay.
@Test func twoInstallationsRaceForOneRevision() throws {
  let first = AuthorityIdentifier(UUID())
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  try startAndCancel(&reducer, installation: first, generation: 7)
  let revision = reducer.revision
  let other = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1, revision: revision,
    ownerUID: 502)
  let firstAgain = try prepareFixture(
    installationID: first, epoch: 1, generation: 8, revision: revision)
  try reducer.prepare(other.input)
  let afterTheWinner = reducer
  #expect(authorityErrorCode { try reducer.prepare(firstAgain.input) } == .staleOperation)
  #expect(reducer == afterTheWinner)
  #expect(reducer.replayCursor?.installationID == other.operation.root.installationID)
}

/// The admission check a service runs before it touches a ticket, a secret or
/// the genesis record refuses what the prepare would.
@Test func theAdmissionCheckRefusesWhatThePrepareWould() throws {
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  let installation = AuthorityIdentifier(UUID())
  let first = try prepareFixture(
    installationID: installation, epoch: 1, generation: 7, revision: 1)
  try reducer.requirePrepareAdmissible(first.input.request)
  try reducer.prepare(first.input)
  let stale = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1, revision: 1)
  #expect(
    authorityErrorCode { try reducer.requirePrepareAdmissible(stale.input.request) }
      == .staleOperation)
  let conflicting = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1,
    revision: reducer.revision)
  #expect(
    authorityErrorCode { try reducer.requirePrepareAdmissible(conflicting.input.request) }
      == .globalLeaseConflict)
  try reducer.abortPrepared(operation: first.operation, expectedRevision: reducer.revision)
  _ = try reducer.applyOffProof(exactOffProof(), expectedRevision: reducer.revision)
  let replayed = try prepareFixture(
    installationID: installation, epoch: 1, generation: 7, revision: reducer.revision)
  #expect(
    authorityErrorCode { try reducer.requirePrepareAdmissible(replayed.input.request) }
      == .replayRejected)
}

@Test func lexicographicReplayOrderingAndExpectedRevisionAreExact() throws {
  let installation = AuthorityIdentifier(UUID())
  let cursor = try ReplayCursor(
    installationID: installation, acceptedEpoch: 4, acceptedGeneration: 99,
    revision: 7, previousRecordSHA256: reducerRecordDigest)
  var reducer = try GlobalAuthorityReducer(
    state: .off, revision: 7, replayCursor: cursor)

  let staleRevision = try prepareFixture(
    installationID: installation, epoch: 5, generation: 1, revision: 6)
  #expect(
    authorityErrorCode { try reducer.prepare(staleRevision.input) }
      == .staleOperation)

  let sameEpochLowerGeneration = try prepareFixture(
    installationID: installation, epoch: 4, generation: 98, revision: 7)
  #expect(
    authorityErrorCode { try reducer.prepare(sameEpochLowerGeneration.input) }
      == .replayRejected)

  let newerEpoch = try prepareFixture(
    installationID: installation, epoch: 5, generation: 1, revision: 7)
  try reducer.prepare(newerEpoch.input)
  #expect(reducer.replayCursor?.acceptedEpoch == 5)
  #expect(reducer.replayCursor?.acceptedGeneration == 1)
}

@Test func leaseCannotTransferAcrossUsersOrConnectionsAndActiveNeedsExactAgreement() throws {
  let fixture = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1,
    revision: 1)
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  try reducer.prepare(fixture.input)

  #expect(
    authorityErrorCode { try reducer.bindOwner(binding(fixture, ownerUID: 502)) }
      == .globalAuthorityIdentityRejected)
  #expect(
    authorityErrorCode { try reducer.bindOwner(binding(fixture, nonce: otherReducerNonce)) }
      == .globalAuthorityIdentityRejected)
  try reducer.bindOwner(binding(fixture))

  let wrongReady = try ReadyAttestation(
    operation: fixture.operation,
    leaseID: fixture.leaseID,
    runtimeDigest: otherReducerNonce,
    ownerRole: .proxyAgent,
    readyFlags: .all,
    packetPumpLimits: nil,
    monotonicTimestamp: 10)
  #expect(
    authorityErrorCode {
      try reducer.attestReady(
        wrongReady, ownerUID: 501,
        connectionNonce: reducerNonce)
    } == .staleOperation)
  #expect(reducer.state == .starting)

  let ready = try readyAttestation(fixture)
  try reducer.attestReady(
    ready, ownerUID: 501,
    connectionNonce: reducerNonce)
  #expect(reducer.state == .active)
  #expect(reducer.lease?.state == .active)
  #expect(
    authorityErrorCode {
      _ = try reducer.leaseForOwner(ownerUID: 502, connectionNonce: reducerNonce)
    } == .globalAuthorityIdentityRejected)

  try reducer.revokeForConsoleChange(
    liveConsoleUID: 502, ownerConnectionNonce: reducerNonce)
  #expect(reducer.state == .stopping)
  #expect(reducer.lease?.state == .revoked)
  #expect(
    authorityErrorCode {
      try reducer.attestStopped(
        stoppedAttestation(fixture), ownerUID: 502,
        connectionNonce: reducerNonce)
    } == .globalAuthorityIdentityRejected)
  try reducer.attestStopped(
    stoppedAttestation(fixture), ownerUID: 501,
    connectionNonce: reducerNonce)
}

@Test func boundStartingOwnerCanAtomicallyAttestStoppedAndRetryIdempotently() throws {
  let fixture = try prepareFixture(
    installationID: AuthorityIdentifier(UUID()), epoch: 1, generation: 1,
    revision: 1, mode: .tunnel)
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  try reducer.prepare(fixture.input)
  try reducer.bindOwner(binding(fixture))
  #expect(reducer.state == .starting)
  #expect(reducer.retainsCapabilityOrTicket)
  #expect(reducer.retainsSecretBuffer)

  let revisionBeforeStop = reducer.revision
  let stopped = try stoppedAttestation(fixture)
  let firstRevision = try reducer.attestStopped(
    stopped, ownerUID: 501, connectionNonce: reducerNonce)
  #expect(firstRevision == revisionBeforeStop + 1)
  #expect(reducer.state == .stopping)
  #expect(reducer.lease?.state == .stopping)
  #expect(!reducer.retainsCapabilityOrTicket)
  #expect(!reducer.retainsSecretBuffer)
  #expect(reducer.ownerStopped)
  #expect(reducer.lastMutation == .ownerStopped)

  let retryRevision = try reducer.attestStopped(
    stopped, ownerUID: 501, connectionNonce: reducerNonce)
  #expect(retryRevision == firstRevision)
  #expect(reducer.revision == firstRevision)
}
@Test func anyOffAmbiguityQuarantinesAndCannotAdmitAnotherOwner() throws {
  let installation = AuthorityIdentifier(UUID())
  let fixture = try prepareFixture(
    installationID: installation, epoch: 1, generation: 1, revision: 1)
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()
  try reducer.prepare(fixture.input)
  try reducer.bindOwner(binding(fixture))
  try reducer.beginStop(
    BeginStopRequest(
      operation: fixture.operation, leaseID: fixture.leaseID,
      expectedRevision: reducer.revision))
  try reducer.attestStopped(
    stoppedAttestation(fixture), ownerUID: 501,
    connectionNonce: reducerNonce)

  let ambiguous = GlobalOffProof(
    leaseReleased: true, capabilityOrTicketCleared: true,
    secretBufferCleared: true, ownerEndpointCleared: true,
    cleanup: .systemProxy(listenerClosed: true, systemConfigurationRestored: false),
    managedTunnel: .disconnected)
  let beforeQuarantine = reducer.revision
  let quarantineRevision = beforeQuarantine + 1
  #expect(
    try reducer.applyOffProof(
      ambiguous, expectedRevision: beforeQuarantine)
      == .quarantined(revision: quarantineRevision))
  #expect(reducer.state == .quarantined)

  let next = try prepareFixture(
    installationID: installation, epoch: 1, generation: 2,
    revision: reducer.revision)
  #expect(authorityErrorCode { try reducer.prepare(next.input) } == .quarantined)
  let beforeOff = reducer.revision
  #expect(
    try reducer.applyOffProof(
      exactOffProof(), expectedRevision: beforeOff)
      == .off(revision: beforeOff + 1))
  #expect(reducer.state == .off)
  #expect(reducer.lease == nil)
}

/// The installation, epoch and generation the replay cursor names.
private struct CursorGeneration: Equatable {
  let installationID: AuthorityIdentifier
  let epoch: UInt64
  let generation: UInt64

  init?(_ reducer: GlobalAuthorityReducer) {
    guard let cursor = reducer.replayCursor else { return nil }
    installationID = cursor.installationID
    epoch = cursor.acceptedEpoch
    generation = cursor.acceptedGeneration
  }

  init(_ fixture: PrepareFixture) {
    installationID = fixture.operation.root.installationID
    epoch = fixture.operation.root.epoch
    generation = fixture.operation.root.generation
  }
}

/// A Host takes a replay cursor past a stop's generation for proof that the
/// stop's lease ended through a proven Off. That holds because only a prepare
/// moves the cursor's installation, epoch and generation: every other step of
/// a lease, a revocation, a quarantine, a recovery and Off keep them.
@Test func onlyAPrepareMovesTheReplayCursorsGeneration() throws {
  let installation = AuthorityIdentifier(UUID())
  var reducer = try GlobalAuthorityReducer.unEnrolledOff()

  let first = try prepareFixture(
    installationID: installation, epoch: 1, generation: 1, revision: reducer.revision)
  try reducer.prepare(first.input)
  #expect(CursorGeneration(reducer) == CursorGeneration(first))
  try reducer.bindOwner(binding(first))
  try reducer.attestReady(readyAttestation(first), ownerUID: 501, connectionNonce: reducerNonce)
  #expect(reducer.state == .active)
  try reducer.beginStop(
    BeginStopRequest(
      operation: first.operation, leaseID: first.leaseID, expectedRevision: reducer.revision))
  try reducer.attestStopped(
    stoppedAttestation(first), ownerUID: 501, connectionNonce: reducerNonce)
  #expect(CursorGeneration(reducer) == CursorGeneration(first))
  let stopped = reducer.revision
  #expect(
    try reducer.applyOffProof(exactOffProof(), expectedRevision: stopped)
      == .off(revision: stopped + 1))
  #expect(CursorGeneration(reducer) == CursorGeneration(first))

  let aborted = try prepareFixture(
    installationID: installation, epoch: 1, generation: 2, revision: reducer.revision)
  try reducer.prepare(aborted.input)
  #expect(CursorGeneration(reducer) == CursorGeneration(aborted))
  try reducer.abortPrepared(operation: aborted.operation, expectedRevision: reducer.revision)
  let abortedRevision = reducer.revision
  #expect(
    try reducer.applyOffProof(exactOffProof(), expectedRevision: abortedRevision)
      == .off(revision: abortedRevision + 1))
  #expect(CursorGeneration(reducer) == CursorGeneration(aborted))

  let revoked = try prepareFixture(
    installationID: installation, epoch: 2, generation: 1, revision: reducer.revision)
  try reducer.prepare(revoked.input)
  try reducer.bindOwner(binding(revoked))
  try reducer.attestReady(
    readyAttestation(revoked), ownerUID: 501, connectionNonce: reducerNonce)
  try reducer.revokeForConsoleChange(liveConsoleUID: 502, ownerConnectionNonce: reducerNonce)
  let ambiguous = GlobalOffProof(
    leaseReleased: true, capabilityOrTicketCleared: true,
    secretBufferCleared: true, ownerEndpointCleared: true,
    cleanup: .systemProxy(listenerClosed: true, systemConfigurationRestored: false),
    managedTunnel: .disconnected)
  let revokedRevision = reducer.revision
  #expect(
    try reducer.applyOffProof(ambiguous, expectedRevision: revokedRevision)
      == .quarantined(revision: revokedRevision + 1))
  #expect(CursorGeneration(reducer) == CursorGeneration(revoked))

  var recovered = try GlobalAuthorityReducer.recovering(
    revision: reducer.revision, replayCursor: reducer.replayCursor)
  #expect(CursorGeneration(recovered) == CursorGeneration(revoked))
  let recoveredRevision = recovered.revision
  #expect(
    try recovered.applyOffProof(exactOffProof(), expectedRevision: recoveredRevision)
      == .off(revision: recoveredRevision + 1))
  #expect(CursorGeneration(recovered) == CursorGeneration(revoked))
}

@Test func recoveryNeverConvertsUnknownCleanupToOff() throws {
  let installation = AuthorityIdentifier(UUID())
  let cursor = try ReplayCursor(
    installationID: installation, acceptedEpoch: 8, acceptedGeneration: 13,
    revision: 21, previousRecordSHA256: reducerRecordDigest)
  var reducer = try GlobalAuthorityReducer.recovering(
    revision: 21, replayCursor: cursor)
  let unknown = GlobalOffProof(
    leaseReleased: true, capabilityOrTicketCleared: true,
    secretBufferCleared: true, ownerEndpointCleared: true,
    cleanup: .unknown, managedTunnel: .unknown)

  #expect(
    try reducer.applyOffProof(unknown, expectedRevision: 21)
      == .quarantined(revision: 22))
  #expect(reducer.state == .quarantined)
  #expect(reducer.replayCursor == cursor)

  #expect(
    try reducer.applyOffProof(exactOffProof(), expectedRevision: 22)
      == .off(revision: 23))
  #expect(reducer.state == .off)
  #expect(reducer.replayCursor?.acceptedGeneration == 13)
}
