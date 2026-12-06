import CryptoKit
import Darwin
import Foundation
import Testing

@testable import CFWGlobalAuthority
@testable import CFWSharedProtocol

// Each macOS user's app has its own installation: its Keychain lineage holds a
// random installation ID and its own generations, starting from epoch 1.

private func switchDigest(_ text: String) -> CFWSharedProtocol.SHA256Digest {
  try! CFWSharedProtocol.SHA256Digest(
    hex: SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined())
}

private func consoleHost(uid: UInt32) -> PeerIdentity {
  PeerIdentity(
    connectionIdentityDigest: switchDigest("host-\(uid)"), pid: pid_t(uid), euid: uid,
    auditSessionID: uid + 17, role: .host, consoleUID: uid)
}

/// The ProxyAgent of `uid`, in the audit session of `sessionUID`'s console
/// login, its own by default.
private func proxyAgent(uid: UInt32, sessionUID: UInt32? = nil) -> PeerIdentity {
  let session = sessionUID ?? uid
  return PeerIdentity(
    connectionIdentityDigest: switchDigest("agent-\(uid)"), pid: pid_t(uid + 1_000),
    euid: uid, auditSessionID: session + 17, role: .proxyAgent, consoleUID: session)
}

private func provider(consoleUID: UInt32) -> PeerIdentity {
  PeerIdentity(
    connectionIdentityDigest: switchDigest("provider"), pid: 4_000, euid: 0,
    auditSessionID: 0, role: .provider, consoleUID: consoleUID)
}

private struct SwitchConsole: LiveConsoleUserResolving {
  let uid: uid_t?
  func liveConsoleUID() -> uid_t? { uid }
}

private func switchCode(_ body: () throws -> Void) -> AuthorityErrorCode? {
  do {
    try body()
    return nil
  } catch let error as AuthorityDomainError {
    return error.code
  } catch {
    Issue.record("unexpected error \(error)")
    return nil
  }
}

private func switchJournalDirectory() throws -> URL {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent(
    "cfw-authority-installation-switch-\(UUID().uuidString)", isDirectory: true)
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
  guard chmod(root.path, 0o700) == 0, let canonical = realpath(root.path, nil) else {
    throw CocoaError(.fileWriteUnknown)
  }
  defer { free(canonical) }
  return URL(fileURLWithPath: String(cString: canonical), isDirectory: true)
}

/// A journal store in a fresh directory, removed with the directory after `body`.
private func withSwitchStore<Result>(
  _ body: (DescriptorRelativeAuthorityJournalStore) throws -> Result
) throws -> Result {
  let root = try switchJournalDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  return try body(
    DescriptorRelativeAuthorityJournalStore(
      testingRootPath: root.path, expectedOwnerUID: getuid(),
      anchorStore: InMemoryAuthorityJournalAnchorStore()))
}

/// Asks the Authority, as the console Host of `ownerUID`, to prepare a start of
/// `mode` for `installation`, at `expectedRevision` or the current revision.
private func prepareStart(
  _ core: GlobalAuthorityServiceCore, mode: AuthorityMode = .systemProxy, ownerUID: UInt32,
  installation: AuthorityIdentifier, generation: UInt64, expectedRevision: UInt64? = nil
) throws -> PreparedStart {
  let configuration = Data("{\"inbounds\":[]}".utf8)
  let configurationDigest = switchDigest("{\"inbounds\":[]}")
  let identity = switchDigest("identity-\(mode.rawValue)")
  let revision = expectedRevision ?? core.currentRevision
  let operation = try OperationContext(
    operationID: AuthorityIdentifier(UUID()),
    root: RootContext(installationID: installation, epoch: 1, generation: generation),
    mode: mode, configSHA256: configurationDigest, identitySHA256: identity,
    ownerUID: ownerUID, authorityRevision: revision)
  let descriptor = try AuthorityConfigurationDescriptor(
    byteCount: UInt32(configuration.count), configSHA256: configurationDigest,
    identitySHA256: identity,
    credentialAudience: CredentialAudience(profileID: UUID(), profileDigest: identity),
    credentialSlots: [],
    tunnelOptions: mode == .tunnel ? TunnelNetworkOptions(ipv6Enabled: true, mtu: 1_500) : nil)
  return try core.prepare(
    PrepareStartRequest(
      operation: operation, expectedRevision: revision, configuration: descriptor),
    configuration: configuration, secretPayload: nil, peer: consoleHost(uid: ownerUID))
}

/// Prepares a System Proxy start and cancels it before its owner came, which
/// proves Off.
private func startAndCancel(
  _ core: GlobalAuthorityServiceCore, ownerUID: UInt32, installation: AuthorityIdentifier,
  generation: UInt64
) throws {
  let prepared = try prepareStart(
    core, ownerUID: ownerUID, installation: installation, generation: generation)
  defer { prepared.erase() }
  _ = try core.cancelPrepared(
    CancelPreparedRequest(operation: prepared.operation, expectedRevision: core.currentRevision),
    peer: consoleHost(uid: ownerUID))
}

/// Proves Off on a Recovering Authority as a Host does, at the cursor its
/// snapshot names.
private func reconcile(
  _ core: GlobalAuthorityServiceCore, as peer: PeerIdentity
) throws -> ReconcileOffReceipt {
  let cursor = try #require(try core.snapshot(peer: peer).replayCursor)
  return try core.reconcileOff(
    ReconcileOffRequest(
      expectedRevision: cursor.revision, replayCursor: cursor,
      proxy: RecoveryProxyOffEvidence(
        ownershipCleared: true, listenerClosed: true,
        effectiveSystemConfigurationRestored: true),
      provider: RecoveryProviderOffEvidence(
        ownershipCleared: true, libboxStopped: true, packetPumpClosed: true),
      managedTunnel: .disconnected),
    peer: peer)
}

/// The Authority's genesis names the first installation that asked to start.
/// Once that installation's lease ended with a proven Off, another user's app,
/// with its own installation, starts, and the journal store reads that start
/// back. The first user's Host then learns only that a lease it does not hold
/// exists.
@Test func anotherUsersInstallationStartsOnceTheNetworkIsOff() throws {
  try withSwitchStore { store in
    let core = GlobalAuthorityServiceCore(
      reducer: try .unEnrolledOff(), journal: store, processTable: EmptyAuthorityProcessTable())
    try startAndCancel(
      core, ownerUID: 501, installation: AuthorityIdentifier(UUID()), generation: 9)
    #expect(core.authorityState == .off)

    let second = AuthorityIdentifier(UUID())
    let prepared = try prepareStart(core, ownerUID: 502, installation: second, generation: 1)
    prepared.erase()
    #expect(core.authorityState == .preparing)
    #expect(try core.snapshot(peer: consoleHost(uid: 502)).replayCursor?.installationID == second)
    #expect(
      switchCode { _ = try core.snapshot(peer: consoleHost(uid: 501)) } == .globalLeaseConflict)

    let restart = store.recover()
    #expect(restart.posture == .recovering(.stopOwner))
    #expect(restart.committedState?.installationID == second)
    #expect(restart.committedState?.transition == .prepare)
    #expect(restart.committedState?.ownerUID == 502)
  }
}

/// A start the admission check refuses writes nothing, not even the genesis
/// record of a store that has none.
@Test func aRefusedFirstStartWritesNothing() throws {
  try withSwitchStore { store in
    let core = GlobalAuthorityServiceCore(
      reducer: try .unEnrolledOff(), journal: store, processTable: EmptyAuthorityProcessTable())
    #expect(
      switchCode {
        _ = try prepareStart(
          core, ownerUID: 501, installation: AuthorityIdentifier(UUID()), generation: 1,
          expectedRevision: 2)
      } == .staleOperation)
    #expect(store.recover().committedState == nil)
    #expect(core.currentRevision == 1)
  }
}

/// Two users' Hosts that read the same Off race for its revision. The start
/// that lost is stale before it touches a ticket or a secret, and the ticket of
/// the start that won still redeems.
@Test func aTunnelStartThatLostTheRaceIsStaleAndLeavesTheWinnersTicket() throws {
  try withSwitchStore { store in
    let core = GlobalAuthorityServiceCore(
      reducer: try .unEnrolledOff(), journal: store, processTable: EmptyAuthorityProcessTable())
    let revision = core.currentRevision
    let winner = try prepareStart(
      core, mode: .tunnel, ownerUID: 501, installation: AuthorityIdentifier(UUID()),
      generation: 9, expectedRevision: revision)
    defer { winner.erase() }
    #expect(
      switchCode {
        let loser = try prepareStart(
          core, mode: .tunnel, ownerUID: 502, installation: AuthorityIdentifier(UUID()),
          generation: 1, expectedRevision: revision)
        loser.erase()
      } == .staleOperation)

    let redeemed = try core.redeemTunnelTicket(
      RedeemTunnelTicketRequest(ticket: #require(winner.ticket)),
      peer: provider(consoleUID: 501), peerID: UUID())
    redeemed.transport.erase()
    #expect(core.authorityState == .starting)
  }
}

/// A console switch aborts the first user's start that no owner bound yet, and
/// the new console user starts. The first user's agent, in its own audit
/// session, then cannot bind the start the switch aborted, and neither can an
/// agent of the first user inside the new user's audit session: the aborted
/// start's capability binds nothing.
@Test func aConsoleSwitchAbortsAnUnboundStartAndTheNewUserStarts() throws {
  try withSwitchStore { store in
    let core = GlobalAuthorityServiceCore(
      reducer: try .unEnrolledOff(), journal: store, processTable: EmptyAuthorityProcessTable())
    let first = try prepareStart(
      core, ownerUID: 501, installation: AuthorityIdentifier(UUID()), generation: 9)
    defer { first.erase() }
    let supervisor = AuthorityLivenessSupervisor(
      core: core, consoleResolver: SwitchConsole(uid: 502))
    #expect(try supervisor.observeConsoleUser() == .forcedStop(.consoleUserChange))
    #expect(core.authorityState == .off)

    let second = try prepareStart(
      core, ownerUID: 502, installation: AuthorityIdentifier(UUID()), generation: 1)
    defer { second.erase() }
    let revision = core.currentRevision
    // A bind erases the capability it presents, so each attempt presents a copy.
    let capability = try #require(first.ownerCapability).withUnsafeBytes { Data($0) }
    func bindFirstStart(as agent: PeerIdentity) throws -> AuthorityErrorCode? {
      let presented = try OwnerCapability(copying: capability)
      return switchCode {
        _ = try core.bindProxyOwner(
          BindProxyOwnerRequest(
            operation: first.operation, leaseID: first.leaseID, capability: presented),
          peer: agent, peerID: UUID())
      }
    }
    #expect(try bindFirstStart(as: proxyAgent(uid: 501)) == .globalAuthorityIdentityRejected)
    #expect(try bindFirstStart(as: proxyAgent(uid: 501, sessionUID: 502)) == .ticketInvalid)
    #expect(core.currentRevision == revision)
    #expect(core.leaseOwnerUID == 502)
  }
}

/// A restart rebuilds the cursor of the installation that started last. The
/// first user's Host proves Off at that cursor and starts again, which needs
/// no tuple beyond its own earlier ones.
@Test func aRestartAfterASwitchRebuildsTheLastInstallationsCursor() throws {
  try withSwitchStore { store in
    let core = GlobalAuthorityServiceCore(
      reducer: try .unEnrolledOff(), journal: store, processTable: EmptyAuthorityProcessTable())
    let first = AuthorityIdentifier(UUID())
    try startAndCancel(core, ownerUID: 501, installation: first, generation: 9)
    let second = AuthorityIdentifier(UUID())
    let prepared = try prepareStart(core, ownerUID: 502, installation: second, generation: 1)
    prepared.erase()

    let restart = store.recover()
    #expect(restart.posture == .recovering(.stopOwner))
    let restarted = GlobalAuthorityServiceCore(
      reducer: try .reconciled(from: restart), journal: store,
      processTable: EmptyAuthorityProcessTable())
    let snapshot = try restarted.snapshot(peer: consoleHost(uid: 501))
    #expect(snapshot.state == .recovering)
    #expect(snapshot.replayCursor?.installationID == second)

    let receipt = try reconcile(restarted, as: consoleHost(uid: 501))
    #expect(receipt.revision == snapshot.revision + 1)
    #expect(restarted.authorityState == .off)
    try startAndCancel(restarted, ownerUID: 501, installation: first, generation: 10)
    #expect(store.recover().committedState?.installationID == first)
    #expect(
      switchCode {
        _ = try prepareStart(restarted, ownerUID: 501, installation: first, generation: 10)
      } == .replayRejected)
  }
}
