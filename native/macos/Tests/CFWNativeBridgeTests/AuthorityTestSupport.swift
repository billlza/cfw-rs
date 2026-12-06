import CFWAppleNetwork
import CFWSharedProtocol
import Foundation

struct TestAuthorityServiceController: GlobalAuthorityServiceControlling {
  func registrationStatus() -> GlobalAuthorityRegistrationStatus { .enabled }
  func ensureRegistered() throws {}
}

actor TestAuthorityClient: AuthorityClient {
  private var operation: OperationContext?
  private var leaseID: AuthorityIdentifier?
  private var state: AuthorityState = .off
  private var revision: UInt64 = 1

  func prepare(
    _ request: PrepareStartRequest,
    configuration: SensitiveBytes,
    secrets: SensitiveBytes?
  ) async throws -> PreparedStart {
    defer {
      configuration.erase()
      secrets?.erase()
    }
    operation = request.operation
    let leaseID = AuthorityIdentifier(UUID())
    self.leaseID = leaseID
    state = .preparing
    revision = request.expectedRevision + 1
    let ticket = request.operation.mode == .tunnel
      ? try StartTicket(
        copying: Data(repeating: 0x51, count: AuthorityV1Limits.ticketBytes))
      : nil
    let capability = request.operation.mode == .systemProxy
      ? try OwnerCapability(
        copying: Data(repeating: 0x52, count: AuthorityV1Limits.capabilityBytes))
      : nil
    return try PreparedStart(
      operation: request.operation,
      leaseID: leaseID,
      ticket: ticket,
      ownerCapability: capability,
      expiresMonotonic: 10_000,
      preferenceDescriptorSHA256: request.configuration.identitySHA256
    )
  }

  func cancelPrepared(_ context: OperationContext, revision: UInt64) async throws {
    guard operation == context, revision == self.revision else {
      throw AuthorityDomainError(code: .staleOperation)
    }
    state = .off
    self.revision += 2
    leaseID = nil
  }

  func beginStop(_ request: BeginStopRequest) async throws -> StopDirective {
    guard operation == request.operation, leaseID == request.leaseID else {
      throw AuthorityDomainError(code: .staleOperation)
    }
    state = .stopping
    revision += 1
    return try StopDirective(
      operation: request.operation,
      leaseID: request.leaseID,
      deadlineMonotonic: 20_000,
      revision: revision
    )
  }

  func snapshot() async throws -> AuthoritySnapshot {
    guard let operation else {
      throw AuthorityDomainError(code: .globalAuthorityRegistrationRequired)
    }
    let zero = try SHA256Digest(hex: String(repeating: "0", count: 64))
    let cursor = try ReplayCursor(
      installationID: operation.root.installationID,
      acceptedEpoch: operation.root.epoch,
      acceptedGeneration: operation.root.generation,
      revision: revision,
      previousRecordSHA256: zero
    )
    let lease = try leaseID.map {
      try LeaseView(
        leaseID: $0,
        operation: operation,
        state: state == .stopping ? .stopping : .prepared,
        expiryMonotonic: 10_000
      )
    }
    return try AuthoritySnapshot(
      protocolVersion: AuthorityProtocolVersion(),
      state: state,
      revision: revision,
      replayCursor: cursor,
      leaseView: lease,
      lastFailure: nil,
      consoleUID: 501
    )
  }
}
