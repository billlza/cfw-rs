import CFWAppleNetwork
import CFWCredentialTransport
import CFWSharedProtocol
import Darwin
import Foundation

extension NativeBridgeCoordinator {
  func startSystemProxy(_ request: EngineStartRequest) async throws
    -> NativeRuntimeIdentity
  {
    try beginMutation()
    defer { endMutation() }
    try ensureAuthorityRegistered()
    guard request.tunnelOptions == nil else {
      throw NativeBridgeExecutionError.failure(
        .configurationRejected,
        "System Proxy start contains Tunnel network options."
      )
    }
    try preflightCredentials(request)
    do {
      try await proxy.ensureRegistered()
    } catch {
      throw Self.map(error)
    }
    let descriptor = try request.descriptor(slot: .systemProxy)
    var configuration = Data(request.configJSON.utf8)
    defer {
      configuration.resetBytes(in: configuration.startIndex..<configuration.endIndex)
      configuration.removeAll(keepingCapacity: false)
    }
    let prepared = try await prepareAuthorityStart(
      request: request,
      descriptor: descriptor,
      configuration: configuration,
      secrets: nil
    )
    defer { prepared.erase() }
    do {
      try GlobalAuthorityReleaseGate.recordAuthenticatedProof(
        for: prepared.operation.operationID)
      try GlobalAuthorityReleaseGate.requireStartAuthorization(
        for: prepared.operation.operationID)
    } catch {
      try? await authority.cancelPrepared(
        prepared.operation,
        revision: prepared.operation.authorityRevision + 1
      )
      throw Self.map(error)
    }
    guard let capability = prepared.ownerCapability else {
      throw NativeBridgeExecutionError.failure(
        .invalidMessage,
        "Global Authority omitted the System Proxy owner capability."
      )
    }
    let ownerContext = try AuthorityOwnerContext(
      operation: prepared.operation,
      leaseID: prepared.leaseID,
      descriptor: descriptor
    )
    do {
      try configurationStore.persist(configuration, descriptor: descriptor)
      try await proxy.start(
        configuration: descriptor,
        ownerContext: ownerContext,
        capability: capability
      )
    } catch {
      do {
        try await compensateProxyStart(prepared: prepared, descriptor: descriptor)
      } catch {
        throw NativeBridgeExecutionError.failure(
          .cleanupUnproven,
          "System Proxy startup failed and cleanup could not prove Global Off."
        )
      }
      throw Self.map(error)
    }
    let status = try await queryStatus()
    guard case .systemProxy(let runtime) = status,
      runtime.context == request.context,
      runtime.configDigest == request.configDigest.hex,
      runtime.ready
    else {
      throw NativeBridgeExecutionError.failure(
        .identityRejected,
        "ProxyAgent did not return readiness for the exact start request."
      )
    }
    return runtime
  }

  func stopSystemProxy(_ context: EngineCommandContext) async throws {
    try beginMutation()
    defer { endMutation() }
    let snapshot: EngineSnapshot
    do {
      snapshot = try await proxy.snapshot()
    } catch {
      throw Self.map(error)
    }
    guard let descriptor = try Self.activeDescriptor(snapshot, expectedMode: .systemProxy),
      Self.matches(descriptor, context: context)
    else {
      throw NativeBridgeExecutionError.failure(
        .identityRejected,
        "ProxyAgent stop does not match the active generation."
      )
    }
    try await beginAuthorityStop(descriptor: descriptor)
    do {
      try await proxy.stop(configuration: descriptor)
    } catch {
      throw Self.map(error)
    }
    guard case .off = try await queryStatus() else {
      throw NativeBridgeExecutionError.failure(
        .unavailable,
        "ProxyAgent stop did not reach the global Off barrier."
      )
    }
  }

  func installTunnel(_ context: EngineCommandContext) async throws
    -> NativeTunnelInstallOutcome
  {
    try beginMutation()
    defer { endMutation() }
    try ensureAuthorityRegistered()
    guard pendingInstallationContext == nil else {
      throw NativeBridgeExecutionError.failure(
        .busy,
        "A prior System Extension installation request is still pending."
      )
    }
    let result: SystemExtensionInstallResult
    do {
      result = try await tunnel.installTunnel()
    } catch {
      throw Self.map(error)
    }
    switch result {
    case .completed:
      return .ready
    case .awaitingApproval:
      pendingInstallationContext = context
      return .awaitingApproval
    case .requiresRestart:
      throw NativeBridgeExecutionError.failure(
        .unavailable,
        "System Extension activation requires a restart before Tunnel can start."
      )
    }
  }

  func cancelTunnelInstall(_ context: EngineCommandContext) async throws {
    try beginMutation()
    defer { endMutation() }
    try ensureAuthorityRegistered()
    guard pendingInstallationContext == context else {
      throw NativeBridgeExecutionError.failure(
        .identityRejected,
        "Tunnel installation cancellation does not match the pending generation."
      )
    }
    await tunnel.cancelTunnelInstallationWait()
    pendingInstallationContext = nil
  }

  func startTunnel(_ request: EngineStartRequest) async throws -> NativeRuntimeIdentity {
    try beginMutation()
    defer { endMutation() }
    guard request.tunnelOptions != nil else {
      throw NativeBridgeExecutionError.failure(
        .configurationRejected,
        "Tunnel start omits required network options."
      )
    }
    var credentialMaterial: CredentialMaterial
    do {
      credentialMaterial = try credentialVault.resolve(slots: request.credentialSlots)
    } catch {
      throw Self.map(error)
    }
    defer { credentialMaterial.erase() }
    var credentialPayload: Data?
    if !request.credentialSlots.isEmpty {
      do {
        credentialPayload = try EphemeralCredentialCodec.encode(credentialMaterial)
      } catch {
        throw Self.map(error)
      }
    }
    defer {
      if var payload = credentialPayload {
        credentialPayload = nil
        payload.resetBytes(in: payload.startIndex..<payload.endIndex)
        payload.removeAll(keepingCapacity: false)
      }
    }
    let descriptor = try request.descriptor(slot: .tunnel)
    do {
      try await tunnel.startTunnel(
        configuration: Data(request.configJSON.utf8),
        descriptor: descriptor,
        credentialPayload: credentialPayload
      )
      let clock = ContinuousClock()
      let deadline = clock.now.advanced(by: .seconds(10))
      while clock.now < deadline {
        let providerSnapshot = try await tunnel.snapshot()
        if providerSnapshot.state.kind == .tunnelActive {
          let status = try await queryStatus()
          guard case .tunnel(let runtime) = status else {
            throw NativeBridgeExecutionError.failure(
              .identityRejected,
              "Packet Tunnel provider was ready without matching global ownership."
            )
          }
          guard runtime.context == request.context,
            runtime.configDigest == request.configDigest.hex,
            runtime.ready
          else {
            throw NativeBridgeExecutionError.failure(
              .identityRejected,
              "Packet Tunnel readiness does not match the exact start request."
            )
          }
          return runtime
        }
        if providerSnapshot.state.kind == .failed {
          throw NativeBridgeExecutionError.failure(
            .unavailable,
            "Packet Tunnel entered a failed state before readiness attestation."
          )
        }
        try await Task.sleep(for: .milliseconds(100))
      }
      throw NativeBridgeExecutionError.failure(
        .timeout,
        "Packet Tunnel did not provide bounded ready attestation."
      )
    } catch {
      do {
        try await compensateTunnelStart(descriptor: descriptor)
      } catch {
        throw NativeBridgeExecutionError.failure(
          .cleanupUnproven,
          "Packet Tunnel startup failed and cleanup could not prove Global Off."
        )
      }
      throw Self.map(error)
    }
  }

  func stopTunnel(_ context: EngineCommandContext) async throws {
    try beginMutation()
    defer { endMutation() }
    let snapshot: EngineSnapshot
    do {
      snapshot = try await tunnel.snapshot()
    } catch {
      throw Self.map(error)
    }
    guard let descriptor = try Self.activeDescriptor(snapshot, expectedMode: .tunnel),
      Self.matches(descriptor, context: context)
    else {
      throw NativeBridgeExecutionError.failure(
        .identityRejected,
        "Packet Tunnel stop does not match the active generation."
      )
    }
    try await beginAuthorityStop(descriptor: descriptor)
    do {
      try await tunnel.stopTunnel(expectedConfiguration: descriptor)
    } catch {
      throw Self.map(error)
    }
    guard case .off = try await queryStatus() else {
      throw NativeBridgeExecutionError.failure(
        .unavailable,
        "Packet Tunnel stop did not reach the global Off barrier."
      )
    }
  }

  private func ensureAuthorityRegistered() throws {
    do {
      try authorityService.ensureRegistered()
    } catch {
      throw Self.map(error)
    }
  }

  private func prepareAuthorityStart(
    request: EngineStartRequest,
    descriptor: ConfigurationDescriptor,
    configuration: Data,
    secrets: SensitiveBytes?
  ) async throws -> PreparedStart {
    let authorityRevision: UInt64
    do {
      let snapshot = try await authority.snapshot()
      guard snapshot.replayCursor.installationID.rawValue == descriptor.installationID else {
        throw AuthorityDomainError(code: .replayRejected)
      }
      authorityRevision = snapshot.revision
    } catch let error as AuthorityDomainError
      where error.code == .globalAuthorityRegistrationRequired
    {
      authorityRevision = 1
    }
    let mode: AuthorityMode = descriptor.slot == .tunnel ? .tunnel : .systemProxy
    let root = try RootContext(
      installationID: AuthorityIdentifier(descriptor.installationID),
      epoch: descriptor.epoch,
      generation: descriptor.generation
    )
    let operation = try OperationContext(
      operationID: AuthorityIdentifier(UUID()),
      root: root,
      mode: mode,
      configSHA256: descriptor.sha256,
      identitySHA256: descriptor.identitySHA256,
      ownerUID: UInt32(getuid()),
      authorityRevision: authorityRevision
    )
    let authorityDescriptor = try AuthorityConfigurationDescriptor(
      byteCount: UInt32(descriptor.byteCount),
      configSHA256: descriptor.sha256,
      identitySHA256: descriptor.identitySHA256,
      credentialSlots: descriptor.credentialSlots,
      tunnelOptions: descriptor.tunnelOptions
    )
    let prepareRequest = try PrepareStartRequest(
      operation: operation,
      expectedRevision: authorityRevision,
      configuration: authorityDescriptor
    )
    let sensitiveConfiguration = try SensitiveBytes(
      copying: configuration,
      maximumCount: AuthorityV1Limits.maximumConfigurationBytes
    )
    return try await authority.prepare(
      prepareRequest,
      configuration: sensitiveConfiguration,
      secrets: secrets
    )
  }

  private func beginAuthorityStop(
    descriptor: ConfigurationDescriptor
  ) async throws {
    let snapshot = try await authority.snapshot()
    guard let lease = snapshot.leaseView,
      Self.matches(lease.operation, descriptor: descriptor)
    else {
      throw AuthorityDomainError(code: .staleOperation)
    }
    switch snapshot.state {
    case .preparing, .starting, .active:
      _ = try await authority.beginStop(
        BeginStopRequest(
          operation: lease.operation,
          leaseID: lease.leaseID,
          expectedRevision: snapshot.revision
        )
      )
    case .stopping:
      return
    case .off, .recovering, .quarantined:
      throw AuthorityDomainError(code: .cleanupUnproven)
    }
  }

  private func compensateProxyStart(
    prepared: PreparedStart,
    descriptor: ConfigurationDescriptor
  ) async throws {
    let snapshot = try await authority.snapshot()
    if snapshot.state == .off { return }
    if snapshot.state == .preparing {
      try await authority.cancelPrepared(
        prepared.operation,
        revision: snapshot.revision
      )
    } else {
      try await beginAuthorityStop(descriptor: descriptor)
      try await proxy.stop(configuration: descriptor)
    }
    guard try await authority.snapshot().state == .off else {
      throw AuthorityDomainError(code: .cleanupUnproven)
    }
  }

  private func compensateTunnelStart(
    descriptor: ConfigurationDescriptor
  ) async throws {
    let snapshot = try await authority.snapshot()
    if snapshot.state == .off { return }
    guard let lease = snapshot.leaseView,
      Self.matches(lease.operation, descriptor: descriptor)
    else {
      throw AuthorityDomainError(code: .cleanupUnproven)
    }
    if snapshot.state == .preparing {
      try await authority.cancelPrepared(
        lease.operation,
        revision: snapshot.revision
      )
    } else {
      try await beginAuthorityStop(descriptor: descriptor)
      try await tunnel.stopTunnel(expectedConfiguration: descriptor)
    }
    guard try await authority.snapshot().state == .off else {
      throw AuthorityDomainError(code: .cleanupUnproven)
    }
  }

  private static func matches(
    _ operation: OperationContext,
    descriptor: ConfigurationDescriptor
  ) -> Bool {
    operation.root.installationID.rawValue == descriptor.installationID
      && operation.root.epoch == descriptor.epoch
      && operation.root.generation == descriptor.generation
      && operation.configSHA256 == descriptor.sha256
      && operation.identitySHA256 == descriptor.identitySHA256
  }
}
