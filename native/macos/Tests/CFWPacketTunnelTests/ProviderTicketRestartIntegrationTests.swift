import CFWCredentialTransport
import CFWLibboxRuntime
import CFWPacketTransport
import CFWSharedProtocol
import Darwin
import Foundation
import Testing

@testable import CFWPacketTunnel

// Integration coverage for task 9.12 (Provider): the ticket-only start coordinator
// returns to a clean idle state after a proven stop and accepts a fresh single-use
// ticket for a subsequent start, and a stop with no active context is a safe no-op
// that attests nothing. All Authority (XPC), libbox, and OS side effects are behind
// injected fakes; no real Network Extension, launchd, or XPC is exercised.

private enum RestartFixtureError: Error { case forced }

/// Authority owner client that issues a FRESH redeemed start (new sensitive
/// buffers) on every redemption, so the same coordinator can be started, stopped,
/// and started again. Records every redeem/ready/stopped interaction.
private final class RestartableOwnerAuthorityClient: EngineOwnerAuthorityClient,
  @unchecked Sendable
{
  private let lock = NSLock()
  private let descriptor: ConfigurationDescriptor
  private var redeemCountValue = 0
  private var readyValue: [ReadyAttestation] = []
  private var stoppedValue: [StoppedAttestation] = []

  init(descriptor: ConfigurationDescriptor) { self.descriptor = descriptor }

  var redeemCount: Int { lock.withLock { redeemCountValue } }
  var readyAttestations: [ReadyAttestation] { lock.withLock { readyValue } }
  var stoppedAttestations: [StoppedAttestation] { lock.withLock { stoppedValue } }

  func bind(
    _ capability: OwnerCapability,
    context: ProxyOwnerContext
  ) async throws -> LeaseView {
    _ = context
    capability.erase()
    throw AuthorityDomainError(code: .globalAuthorityUnavailable)
  }

  func redeem(_ ticket: StartTicket) async throws -> RedeemedTunnelStart {
    ticket.erase()
    lock.withLock { redeemCountValue += 1 }
    return try makeRedeemed(descriptor: descriptor)
  }

  func attestReady(_ attestation: ReadyAttestation) async throws {
    lock.withLock { readyValue.append(attestation) }
  }

  func attestStopped(_ attestation: StoppedAttestation) async throws {
    lock.withLock { stoppedValue.append(attestation) }
  }
}

private final class FakeRestartEngine: PacketEngine, @unchecked Sendable {
  private let lock = NSLock()
  private var ownedDescriptor: Int32 = -1
  private var startCountValue = 0
  private var stopCountValue = 0

  var startCount: Int { lock.withLock { startCountValue } }
  var stopCount: Int { lock.withLock { stopCountValue } }

  deinit { closeOwned() }

  func start(configuration: Data, packetFileDescriptor: Int32, deadline: EngineStartDeadline)
    throws
  {
    lock.withLock {
      startCountValue += 1
      ownedDescriptor = packetFileDescriptor
    }
  }

  func stop() throws(LibboxInstanceUnclosable) {
    lock.withLock {
      stopCountValue += 1
      closeOwnedLocked()
    }
  }

  func healthCheck() throws {}

  private func closeOwned() { lock.withLock { closeOwnedLocked() } }
  private func closeOwnedLocked() {
    guard ownedDescriptor >= 0 else { return }
    Darwin.close(ownedDescriptor)
    ownedDescriptor = -1
  }
}

private struct FakeRestartEngineFactory: PacketEngineFactory {
  let engine: FakeRestartEngine
  func makeEngine() throws -> any PacketEngine { engine }
}

private final class FakeRestartPump: PacketPumping, @unchecked Sendable {
  private let lock = NSLock()
  private var transferred = false
  private var startCountValue = 0
  private var stopCountValue = 0

  var startCount: Int { lock.withLock { startCountValue } }
  var stopCount: Int { lock.withLock { stopCountValue } }

  func takeEngineFileDescriptor() throws -> Int32 {
    try lock.withLock {
      guard !transferred else {
        throw PacketPumpError.engineFileDescriptorAlreadyTransferred
      }
      transferred = true
      let descriptor = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
      guard descriptor >= 0 else { throw RestartFixtureError.forced }
      return descriptor
    }
  }

  func start() throws { lock.withLock { startCountValue += 1 } }
  func stop() { lock.withLock { stopCountValue += 1 } }
}

/// Produces a fresh pump per start, exactly as the production `makePump` seam does,
/// so a stop/restart cycle takes a new engine file descriptor rather than tripping
/// the single-transfer guard on a reused pump.
private final class PumpFactory: @unchecked Sendable {
  private let lock = NSLock()
  private var pumpsValue: [FakeRestartPump] = []
  func make() -> FakeRestartPump {
    let pump = FakeRestartPump()
    lock.withLock { pumpsValue.append(pump) }
    return pump
  }
  var pumps: [FakeRestartPump] { lock.withLock { pumpsValue } }
}

private final class RestartStopResultRecorder: @unchecked Sendable {
  private let lock = NSLock()
  private let semaphore = DispatchSemaphore(value: 0)
  private var resultsValue: [Result<Void, PacketTunnelStopError>] = []

  func record(_ result: Result<Void, PacketTunnelStopError>) {
    lock.withLock { resultsValue.append(result) }
    semaphore.signal()
  }

  func wait() -> Bool { semaphore.wait(timeout: .now() + 2) == .success }
  var results: [Result<Void, PacketTunnelStopError>] { lock.withLock { resultsValue } }
}

private func restartTunnelDescriptor() throws -> ConfigurationDescriptor {
  try ConfigurationDescriptor(
    slot: .tunnel,
    tunnelOptions: TunnelNetworkOptions(ipv6Enabled: true, mtu: 1_500),
    credentialAudience: CredentialAudience(
      profileID: UUID(),
      profileDigest: try SHA256Digest(hex: String(repeating: "ee", count: 32))),
    installationID: UUID(),
    epoch: 1,
    generation: 1,
    byteCount: 2,
    sha256: SHA256Digest(hex: String(repeating: "ab", count: 32)),
    identitySHA256: SHA256Digest(hex: String(repeating: "cd", count: 32)))
}

private func makeRedeemed(
  descriptor: ConfigurationDescriptor
) throws -> RedeemedTunnelStart {
  let operation = try OperationContext(
    operationID: AuthorityIdentifier(UUID()),
    root: RootContext(
      installationID: AuthorityIdentifier(descriptor.installationID),
      epoch: descriptor.epoch,
      generation: descriptor.generation),
    mode: .tunnel,
    configSHA256: descriptor.sha256,
    identitySHA256: descriptor.identitySHA256,
    ownerUID: 501,
    authorityRevision: 1)
  let lease = try LeaseView(
    leaseID: AuthorityIdentifier(UUID()), operation: operation,
    state: .starting, expiryMonotonic: 10_000)
  let configuration = try SensitiveBytes(
    copying: Data("{}".utf8), maximumCount: AuthorityV1Limits.maximumConfigurationBytes)
  let secrets = try AuthoritySecretMaterial(slots: [])
  return try RedeemedTunnelStart(
    operation: operation, lease: lease, configuration: configuration, secrets: secrets)
}

private func makeRestartTicket(byte: UInt8) throws -> StartTicket {
  try StartTicket(copying: Data(repeating: byte, count: AuthorityV1Limits.ticketBytes))
}

private struct RestartCoordinatorFixture {
  let coordinator: TunnelTicketStartCoordinator
  let descriptor: ConfigurationDescriptor
  let authority: RestartableOwnerAuthorityClient
  let engine: FakeRestartEngine
  let pumps: PumpFactory
}

private func makeRestartCoordinator(
  clockValue: UInt64 = 5_000,
  applyGate: NetworkSettingsGate? = nil,
  clearGate: NetworkSettingsGate? = nil
) throws -> RestartCoordinatorFixture {
  let descriptor = try restartTunnelDescriptor()
  let engine = FakeRestartEngine()
  let pumps = PumpFactory()
  let authority = RestartableOwnerAuthorityClient(descriptor: descriptor)
  let dependencies = PacketTunnelSessionDependencies(
    prepareConfiguration: { receivedDescriptor, configuration, _ in
      PreparedTunnelConfiguration(
        descriptor: receivedDescriptor,
        configuration: configuration,
        lease: UnleasedEngineOwnership())
    },
    makePump: { _, _ in pumps.make() },
    applyNetworkSettings: { _, completion in
      if let applyGate {
        applyGate.install(completion)
      } else {
        completion(nil)
      }
    },
    clearNetworkSettings: { completion in
      if let clearGate {
        clearGate.install(completion)
      } else {
        completion(nil)
      }
    })
  let lifecycle = PacketTunnelSessionLifecycle(
    engineFactory: FakeRestartEngineFactory(engine: engine),
    dependencies: dependencies,
    cancelTunnel: { _ in },
    endProcess: { _ in Issue.record("every engine in this test closes") })
  let coordinator = TunnelTicketStartCoordinator(
    authority: authority,
    sessionLifecycle: lifecycle,
    clock: FakeMonotonicClock(value: clockValue))
  return RestartCoordinatorFixture(
    coordinator: coordinator, descriptor: descriptor,
    authority: authority, engine: engine, pumps: pumps)
}

@Suite(.serialized)
struct ProviderTicketRestartIntegrationTests {
  @Test func startStopStartAcceptsAFreshTicketAfterAProvenStop() throws {
    let fixture = try makeRestartCoordinator()

    // First start with a fresh single-use ticket.
    let firstStart = CompletionRecorder()
    fixture.coordinator.start(
      ticket: try makeRestartTicket(byte: 0x11), descriptor: fixture.descriptor
    ) { firstStart.record($0) }
    #expect(firstStart.wait())
    #expect(firstStart.values == [nil])
    #expect(fixture.authority.redeemCount == 1)
    #expect(fixture.engine.startCount == 1)

    // Proven stop returns the coordinator to idle and attests stopped exactly once.
    let stop = RestartStopResultRecorder()
    fixture.coordinator.stop { stop.record($0) }
    #expect(stop.wait())
    #expect(stopSucceeded(stop.results.first))
    #expect(fixture.engine.stopCount == 1)
    #expect(fixture.authority.stoppedAttestations.count == 1)

    // A subsequent start with a DIFFERENT fresh ticket is admitted and redeemed.
    let secondStart = CompletionRecorder()
    fixture.coordinator.start(
      ticket: try makeRestartTicket(byte: 0x22), descriptor: fixture.descriptor
    ) { secondStart.record($0) }
    #expect(secondStart.wait())
    #expect(secondStart.values == [nil])
    #expect(fixture.authority.redeemCount == 2)
    #expect(fixture.engine.startCount == 2)
    #expect(fixture.authority.readyAttestations.count == 2)

    // Clean up the second session.
    let finalStop = RestartStopResultRecorder()
    fixture.coordinator.stop { finalStop.record($0) }
    #expect(finalStop.wait())
    #expect(stopSucceeded(finalStop.results.first))
    #expect(fixture.engine.stopCount == 2)
  }

  @Test func failedSettingsApplyNeedsAProvenClearBeforeAFreshTicket() throws {
    let apply = NetworkSettingsGate()
    let clear = NetworkSettingsGate()
    let fixture = try makeRestartCoordinator(applyGate: apply, clearGate: clear)
    let failed = CompletionRecorder()
    fixture.coordinator.start(
      ticket: try makeRestartTicket(byte: 0x44), descriptor: fixture.descriptor
    ) { failed.record($0) }
    try #require(apply.waitUntilInstalled())
    apply.complete(RestartFixtureError.forced)
    try #require(clear.waitUntilInstalled())
    #expect(failed.values.isEmpty)
    #expect(fixture.authority.stoppedAttestations.isEmpty)
    clear.complete(nil)
    try #require(failed.wait())
    guard case .networkSettings = failed.values.first ?? nil else {
      Issue.record("The original apply failure was lost")
      return
    }
    #expect(fixture.authority.stoppedAttestations.count == 1)
    #expect(fixture.authority.readyAttestations.isEmpty)

    let retry = CompletionRecorder()
    fixture.coordinator.start(
      ticket: try makeRestartTicket(byte: 0x55), descriptor: fixture.descriptor
    ) { retry.record($0) }
    try #require(apply.waitUntilInstalled())
    apply.complete(nil)
    try #require(retry.wait())
    #expect(retry.values == [nil])
    #expect(fixture.authority.redeemCount == 2)
    #expect(fixture.authority.readyAttestations.count == 1)
    let stop = RestartStopResultRecorder()
    fixture.coordinator.stop { stop.record($0) }
    try #require(clear.waitUntilInstalled())
    clear.complete(nil)
    #expect(stop.wait())
    #expect(stopSucceeded(stop.results.first))
    #expect(fixture.authority.stoppedAttestations.count == 2)
  }

  @Test func stoppedAttestationWaitsForTheSuccessfulClearAttempt() throws {
    let clear = NetworkSettingsGate()
    let fixture = try makeRestartCoordinator(clearGate: clear)
    let start = CompletionRecorder()
    fixture.coordinator.start(
      ticket: try makeRestartTicket(byte: 0x66), descriptor: fixture.descriptor
    ) { start.record($0) }
    try #require(start.wait())
    try #require(start.values == [nil])
    let stop = RestartStopResultRecorder()
    fixture.coordinator.stop { stop.record($0) }
    try #require(clear.waitUntilInstalled())
    #expect(fixture.engine.stopCount == 1)
    #expect(fixture.authority.stoppedAttestations.isEmpty)
    clear.complete(RestartFixtureError.forced)
    try #require(stop.wait())
    guard case .failure(.localRuntime(.networkSettings)) = stop.results.first else {
      Issue.record("A failed settings clear must fail the stop")
      return
    }
    let refused = CompletionRecorder()
    fixture.coordinator.start(
      ticket: try makeRestartTicket(byte: 0x77), descriptor: fixture.descriptor
    ) { refused.record($0) }
    #expect(refused.wait())
    #expect(refused.values == [.lifecycleConflict])
    #expect(fixture.authority.redeemCount == 1)
    let retry = RestartStopResultRecorder()
    fixture.coordinator.stop { retry.record($0) }
    try #require(clear.waitUntilInstalled())
    clear.complete(nil, attempt: 0)
    clear.complete(nil, attempt: 1)
    try #require(retry.wait())
    #expect(stopSucceeded(retry.results.first))
    #expect(fixture.engine.stopCount == 1)
    #expect(fixture.authority.stoppedAttestations.count == 1)
    #expect(fixture.authority.stoppedAttestations.first?.osRestored == true)
  }

  @Test func stopWithoutAnActiveContextAttestsNothing() throws {
    let fixture = try makeRestartCoordinator()

    let stop = RestartStopResultRecorder()
    fixture.coordinator.stop { stop.record($0) }
    #expect(stop.wait())
    #expect(stopSucceeded(stop.results.first))

    // No start ever occurred: nothing is redeemed and no stopped attestation is
    // sent to the Authority for a context that was never bound.
    #expect(fixture.authority.redeemCount == 0)
    #expect(fixture.authority.stoppedAttestations.isEmpty)
    #expect(fixture.engine.startCount == 0)
  }
}
