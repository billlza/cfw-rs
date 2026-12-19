import CFWCredentialTransport
import CFWLibboxRuntime
import CFWPacketTransport
import CFWSharedProtocol
import Foundation

/// Evidence produced only after every provider-owned tunnel resource has crossed
/// its teardown barrier. The initializer is file-private so callers
/// cannot manufacture a successful stop without going through the lifecycle.
struct PacketTunnelStopProof: Equatable, Sendable {
  let libboxStopped: Bool
  let transportClosed: Bool
  let osRestored: Bool

  fileprivate init() {
    libboxStopped = true
    transportClosed = true
    // No settings were submitted, or Network Extension acknowledged the
    // clear after the last apply completed.
    osRestored = true
  }
}

enum PacketTunnelStopError: Error, Equatable, Sendable {
  case localRuntime(PacketTunnelProviderError)
  case authorityAttestation(PacketTunnelProviderError)

  var providerError: PacketTunnelProviderError {
    switch self {
    case .localRuntime(let error), .authorityAttestation(let error):
      return error
    }
  }
}

typealias PacketTunnelStopResult = Result<PacketTunnelStopProof, PacketTunnelStopError>

private final class ProviderStartCompletion: @unchecked Sendable {
  private let lock = NSLock()
  private var handler: (@Sendable (Error?) -> Void)?

  init(_ handler: @escaping @Sendable (Error?) -> Void) {
    self.handler = handler
  }

  func finish(_ error: Error?) {
    lock.lock()
    let handler = handler
    self.handler = nil
    lock.unlock()
    handler?(error)
  }
}

final class PacketTunnelSessionLifecycle: @unchecked Sendable {
  typealias CancelTunnel = @Sendable (PacketTunnelProviderError) -> Void
  /// Ends the extension's process after libbox could not close a runtime. Only
  /// the process ending releases what that close left open. The lifecycle calls
  /// it before it completes anything with the failure, and it returns at once:
  /// the process ends only after those completions (`PacketTunnelProcessEnd`).
  typealias EndProcess = @Sendable (LibboxInstanceUnclosable) -> Void

  private let engineFactory: any PacketEngineFactory
  private let dependencies: PacketTunnelSessionDependencies
  private let cancelTunnel: CancelTunnel
  private let endProcess: EndProcess
  private let stateQueue = DispatchQueue(label: "com.bill.clashformac.packet-tunnel-state")
  private var engine: (any PacketEngine)?
  private var engineStarted = false
  private var configuration: SensitiveDataBuffer?
  private var engineLease: (any EngineLeaseHolding)?
  private var packetPump: (any PacketPumping)?
  private var lifecycle = Lifecycle.idle
  private var startCompletion: ProviderStartCompletion?
  private var currentSnapshot = EngineSnapshot.off
  private var sequence: UInt64 = 0

  // The settings callback can outlive a cancelled start. A stop may time
  // out, but a later stop must still join any unapplied or uncleared work.
  private enum NetworkSettings: Equatable {
    case none
    case applying(UUID)
    case needsClear
    case clearing(UUID)
  }

  private struct PendingStop {
    let id = UUID()
    let runtimeError: PacketTunnelProviderError?
    var completions: [@Sendable (PacketTunnelStopResult) -> Void]
  }

  private let settingsStopWait: DispatchTimeInterval
  private var networkSettings = NetworkSettings.none
  private var pendingStop: PendingStop?

  private enum Lifecycle {
    case idle
    case starting(UUID)
    case active(UUID)
    case stopping(UUID)
    case failedOwned(UUID)
    /// libbox could not close the engine. Nothing in this process can release
    /// what that close left open, so the engine stays referenced and every
    /// later start and stop fails with the same cause.
    case spent(LibboxInstanceUnclosable)

    var sessionID: UUID? {
      switch self {
      case .starting(let sessionID), .active(let sessionID), .stopping(let sessionID),
        .failedOwned(let sessionID):
        return sessionID
      case .idle, .spent:
        return nil
      }
    }
  }

  init(
    engineFactory: any PacketEngineFactory,
    dependencies: PacketTunnelSessionDependencies,
    settingsStopWait: DispatchTimeInterval = .seconds(2),
    cancelTunnel: @escaping CancelTunnel,
    endProcess: @escaping EndProcess
  ) {
    self.engineFactory = engineFactory
    self.dependencies = dependencies
    self.settingsStopWait = settingsStopWait
    self.cancelTunnel = cancelTunnel
    self.endProcess = endProcess
  }

  /// `deadline` is when the provider's libbox start must have returned; the
  /// provider fixed it when macOS delivered the start.
  func start(
    descriptor: ConfigurationDescriptor,
    configuration: Data,
    credentialMaterial: CredentialMaterial = .empty,
    deadline: EngineStartDeadline,
    completionHandler: @escaping @Sendable (Error?) -> Void
  ) {
    let completion = ProviderStartCompletion(completionHandler)
    stateQueue.async { [self] in
      beginStart(
        descriptor: descriptor,
        configuration: configuration,
        credentialMaterial: credentialMaterial,
        deadline: deadline,
        completion: completion
      )
    }
  }

  func stop(completionHandler: @escaping @Sendable (PacketTunnelStopResult) -> Void) {
    stateQueue.async { [self] in
      performStop(completionHandler: completionHandler)
    }
  }

  func snapshot(completionHandler: @escaping @Sendable (EngineSnapshot) -> Void) {
    stateQueue.async { [self] in
      if case .active(let sessionID) = lifecycle, let engine {
        do {
          try engine.healthCheck()
        } catch {
          failSession(
            sessionID,
            error: .engineStart("Runtime health check failed: \(error.localizedDescription)"),
            cancelTunnel: true
          )
        }
      }
      completionHandler(currentSnapshot)
    }
  }

  func testingSnapshot() -> EngineSnapshot {
    stateQueue.sync { currentSnapshot }
  }

  private func beginStart(
    descriptor requestedDescriptor: ConfigurationDescriptor,
    configuration configurationTemplate: Data,
    credentialMaterial initialCredentialMaterial: CredentialMaterial,
    deadline: EngineStartDeadline,
    completion: ProviderStartCompletion
  ) {
    var credentialMaterial = initialCredentialMaterial
    defer { credentialMaterial.erase() }
    if case .spent(let failure) = lifecycle {
      completion.finish(PacketTunnelProviderError.engineUnclosable(failure))
      return
    }
    guard case .idle = lifecycle, networkSettings == .none, pendingStop == nil else {
      completion.finish(PacketTunnelProviderError.lifecycleConflict)
      return
    }

    let sessionID = UUID()
    lifecycle = .starting(sessionID)
    startCompletion = completion

    var acquiredLease: (any EngineLeaseHolding)?
    var preparedPump: (any PacketPumping)?
    do {
      let prepared: PreparedTunnelConfiguration
      do {
        prepared = try dependencies.prepareConfiguration(
          requestedDescriptor,
          configurationTemplate,
          credentialMaterial
        )
      } catch {
        throw PacketTunnelProviderError.configuration(error.localizedDescription)
      }
      let descriptor = prepared.descriptor
      guard descriptor.slot == .tunnel else {
        throw PacketTunnelProviderError.invalidConfigurationSlot
      }
      guard descriptor == requestedDescriptor else {
        throw PacketTunnelProviderError.malformedProviderConfiguration
      }
      acquiredLease = prepared.lease
      var resolvedConfiguration: Data
      do {
        resolvedConfiguration = try dependencies.resolveConfiguration(
          prepared.configuration,
          descriptor,
          credentialMaterial
        )
      } catch {
        throw PacketTunnelProviderError.configuration(error.localizedDescription)
      }
      let sensitiveConfiguration = SensitiveDataBuffer(copying: resolvedConfiguration)
      resolvedConfiguration.resetBytes(
        in: resolvedConfiguration.startIndex..<resolvedConfiguration.endIndex
      )
      resolvedConfiguration.removeAll(keepingCapacity: false)
      let engine: any PacketEngine
      do {
        engine = try engineFactory.makeEngine()
      } catch {
        throw PacketTunnelProviderError.engineCreation(error.localizedDescription)
      }
      do {
        preparedPump = try dependencies.makePump(descriptor) { [weak self] error in
          self?.packetPumpFailed(error, sessionID: sessionID)
        }
      } catch {
        throw PacketTunnelProviderError.packetPumpSetup(error.localizedDescription)
      }
      guard let pump = preparedPump else {
        throw PacketTunnelProviderError.packetPumpSetup("Packet pump was not created.")
      }
      self.engine = engine
      engineStarted = false
      self.configuration = sensitiveConfiguration
      engineLease = acquiredLease
      packetPump = pump
      acquiredLease = nil
      preparedPump = nil
      transition(kind: .tunnelStarting, configuration: descriptor)

      networkSettings = .applying(sessionID)
      dependencies.applyNetworkSettings(descriptor) { [weak self] error in
        self?.stateQueue.async { [weak self] in
          self?.networkSettingsCompleted(
            for: sessionID,
            descriptor: descriptor,
            deadline: deadline,
            error: error
          )
        }
      }
    } catch {
      preparedPump?.stop()
      do {
        try acquiredLease?.release()
      } catch {
        // The global authority may still own the slot even though no engine
        // started. Preserve the exact lease locally so stop() can retry the
        // release barrier; reporting Off here would create false availability.
        engineLease = acquiredLease
        acquiredLease = nil
        let providerError = PacketTunnelProviderError.configuration(
          "Global engine lease rollback failed: \(error.localizedDescription)"
        )
        if isStarting(sessionID) {
          lifecycle = .failedOwned(sessionID)
          startCompletion = nil
          transitionToFailure(providerError)
        }
        completion.finish(providerError)
        return
      }
      let providerError =
        error as? PacketTunnelProviderError
        ?? PacketTunnelProviderError.engineStart(String(describing: error))
      if isStarting(sessionID) {
        lifecycle = .idle
        startCompletion = nil
        transitionToFailure(providerError)
      }
      completion.finish(providerError)
    }
  }

  private func networkSettingsCompleted(
    for sessionID: UUID,
    descriptor: ConfigurationDescriptor,
    deadline: EngineStartDeadline,
    error: Error?
  ) {
    guard networkSettings == .applying(sessionID) else { return }
    // Even a failed apply can have changed part of the session. Serialize the
    // clear after this callback so a late apply cannot undo it.
    networkSettings = .needsClear
    guard isStarting(sessionID) else {
      clearSettingsIfNeeded()
      return
    }
    if let error {
      failSession(
        sessionID,
        error: .networkSettings(error.localizedDescription),
        cancelTunnel: false
      )
      return
    }
    do {
      guard let engine else {
        throw PacketTunnelProviderError.engineCreation("Packet engine ownership was lost.")
      }
      guard let configuration else {
        throw PacketTunnelProviderError.configuration("Staged configuration ownership was lost.")
      }
      guard let packetPump else {
        throw PacketTunnelProviderError.packetPumpSetup("Packet pump ownership was lost.")
      }
      let engineFileDescriptor: Int32
      do {
        engineFileDescriptor = try packetPump.takeEngineFileDescriptor()
      } catch {
        throw PacketTunnelProviderError.packetPumpSetup(error.localizedDescription)
      }
      do {
        // start() owns the descriptor even when it throws. Mark the engine as
        // owned before entering it so failure cleanup always calls stop() and
        // retains the machine lease if that stop barrier cannot be proven.
        engineStarted = true
        try configuration.withErasingData { configurationData in
          try engine.start(
            configuration: configurationData,
            packetFileDescriptor: engineFileDescriptor,
            deadline: deadline
          )
        }
        self.configuration = nil
      } catch let error as PacketEngineError {
        if error == .startTimedOut {
          throw PacketTunnelProviderError.engineStartTimedOut
        }
        if case .mixedEndpointConflict(let port) = error {
          throw PacketTunnelProviderError.mixedEndpointConflict(port: port)
        }
        if case .controllerEndpointConflict(let port) = error {
          throw PacketTunnelProviderError.controllerEndpointConflict(port: port)
        }
        throw PacketTunnelProviderError.engineStart(error.localizedDescription)
      } catch {
        throw PacketTunnelProviderError.engineStart(error.localizedDescription)
      }
      do {
        try dependencies.recordAcceptance(descriptor)
      } catch {
        throw PacketTunnelProviderError.configuration(
          "Configuration replay protection rejected the generation."
        )
      }
      try packetPump.start()
      lifecycle = .active(sessionID)
      transition(kind: .tunnelActive, configuration: descriptor)
      let completion = startCompletion
      startCompletion = nil
      completion?.finish(nil)
    } catch let error as PacketTunnelProviderError {
      failSession(sessionID, error: error, cancelTunnel: false)
    } catch let error as PacketPumpError {
      failSession(sessionID, error: .packetPump(error), cancelTunnel: false)
    } catch {
      failSession(
        sessionID,
        error: .packetPumpSetup(error.localizedDescription),
        cancelTunnel: false
      )
    }
  }

  private func performStop(
    completionHandler: @escaping @Sendable (PacketTunnelStopResult) -> Void
  ) {
    if case .spent(let failure) = lifecycle {
      completionHandler(.failure(.localRuntime(.engineUnclosable(failure))))
      return
    }
    if pendingStop != nil {
      pendingStop?.completions.append(completionHandler)
      return
    }
    let hadOwnedRuntime =
      engine != nil || packetPump != nil || engineLease != nil || networkSettings != .none
    if let id = lifecycle.sessionID {
      lifecycle = .stopping(id)
    }
    let pendingStart = startCompletion
    startCompletion = nil
    if hadOwnedRuntime || pendingStart != nil,
      let descriptor = currentSnapshot.configuration
    {
      transition(kind: .tunnelStopping, configuration: descriptor)
    }

    pendingStart?.finish(PacketTunnelProviderError.startupCancelled)
    let stopError: PacketTunnelProviderError?
    do {
      stopError = try releaseOwnedRuntime(originalError: nil)
    } catch {
      becomeSpent(
        error, startCompletion: nil, stopCompletion: completionHandler, cancelsTunnel: false)
      return
    }
    let stop = PendingStop(runtimeError: stopError, completions: [completionHandler])
    pendingStop = stop
    guard networkSettings != .none else {
      finishStop(settingsError: nil)
      return
    }
    // Leave room in the Host's five-second stop wait for the runtime close
    // and the Authority acknowledgement. A timeout never releases the gate.
    let stopID = stop.id
    stateQueue.asyncAfter(deadline: .now() + settingsStopWait) { [weak self] in
      guard let self, pendingStop?.id == stopID else { return }
      finishStop(settingsError: .networkSettings("Timed out waiting for tunnel settings cleanup."))
    }
    clearSettingsIfNeeded()
  }

  private func clearSettingsIfNeeded() {
    guard networkSettings == .needsClear else { return }
    let operation = UUID()
    networkSettings = .clearing(operation)
    dependencies.clearNetworkSettings { [weak self] error in
      self?.stateQueue.async { [weak self] in
        guard let self, networkSettings == .clearing(operation) else { return }
        if let error {
          networkSettings = .needsClear
          finishStop(settingsError: .networkSettings(error.localizedDescription))
        } else {
          networkSettings = .none
          finishStop(settingsError: nil)
        }
      }
    }
  }

  private func finishStop(settingsError: PacketTunnelProviderError?) {
    guard let stop = pendingStop else { return }
    pendingStop = nil
    let result: PacketTunnelStopResult
    if let error = stop.runtimeError ?? settingsError {
      lifecycle = .failedOwned(lifecycle.sessionID ?? UUID())
      transitionToFailure(error)
      result = .failure(.localRuntime(error))
    } else {
      precondition(
        packetPump == nil && engine == nil && !engineStarted && configuration == nil
          && engineLease == nil && networkSettings == .none,
        "A successful packet-tunnel stop must release every provider-owned resource."
      )
      lifecycle = .idle
      transitionToOff()
      result = .success(PacketTunnelStopProof())
    }
    for completion in stop.completions {
      completion(result)
    }
  }

  private func packetPumpFailed(_ error: PacketPumpError, sessionID: UUID) {
    stateQueue.async { [weak self] in
      guard let self, ownsSession(sessionID) else {
        return
      }
      failSession(
        sessionID,
        error: .packetPump(error),
        cancelTunnel: true
      )
    }
  }

  private func failSession(
    _ sessionID: UUID,
    error: PacketTunnelProviderError,
    cancelTunnel: Bool
  ) {
    guard ownsSession(sessionID) else {
      return
    }
    let completion = startCompletion
    startCompletion = nil
    let terminalError: PacketTunnelProviderError
    do {
      terminalError = try releaseOwnedRuntime(originalError: error) ?? error
    } catch {
      becomeSpent(
        error, startCompletion: completion, stopCompletion: nil, cancelsTunnel: cancelTunnel)
      return
    }
    if engine != nil || engineLease != nil || networkSettings != .none {
      lifecycle = .failedOwned(sessionID)
    } else {
      lifecycle = .idle
    }
    transitionToFailure(terminalError)
    completion?.finish(terminalError)
    if cancelTunnel {
      self.cancelTunnel(terminalError)
    }
  }

  /// Throws when libbox could not close the engine, which then stays owned
  /// with the lease.
  private func releaseOwnedRuntime(
    originalError: PacketTunnelProviderError?
  ) throws(LibboxInstanceUnclosable) -> PacketTunnelProviderError? {
    if let packetPump {
      packetPump.stop()
      self.packetPump = nil
    }
    configuration?.erase()
    configuration = nil
    if let engine, engineStarted {
      try engine.stop()
      self.engine = nil
      engineStarted = false
    } else if engine != nil {
      self.engine = nil
      engineStarted = false
    }
    if let engineLease {
      do {
        try engineLease.release()
        self.engineLease = nil
      } catch {
        let context = originalError.map { "; original error: \($0)" } ?? ""
        return .configuration(
          "Global engine lease release failed: \(error.localizedDescription)\(context)"
        )
      }
    }
    return originalError
  }

  /// libbox could not close the engine. The lifecycle keeps the engine and the
  /// lease so nothing claims that the runtime ended, arms the process end, and
  /// then fails the pending completions with the cause. The process ends only
  /// after them.
  private func becomeSpent(
    _ failure: LibboxInstanceUnclosable,
    startCompletion: ProviderStartCompletion?,
    stopCompletion: (@Sendable (PacketTunnelStopResult) -> Void)?,
    cancelsTunnel: Bool
  ) {
    lifecycle = .spent(failure)
    endProcess(failure)
    let error = PacketTunnelProviderError.engineUnclosable(failure)
    transitionToFailure(error)
    startCompletion?.finish(error)
    stopCompletion?(.failure(.localRuntime(error)))
    if cancelsTunnel {
      cancelTunnel(error)
    }
  }

  private func transition(kind: EngineStateKind, configuration: ConfigurationDescriptor) {
    sequence &+= 1
    switch kind {
    case .tunnelStarting:
      currentSnapshot = .tunnelStarting(configuration: configuration, sequence: sequence)
    case .tunnelActive:
      currentSnapshot = .tunnelActive(configuration: configuration, sequence: sequence)
    case .tunnelStopping:
      currentSnapshot = .tunnelStopping(configuration: configuration, sequence: sequence)
    default:
      preconditionFailure("Unsupported provider lifecycle transition: \(kind)")
    }
  }

  private func transitionToFailure(_ error: PacketTunnelProviderError) {
    sequence &+= 1
    let previousConfiguration = currentSnapshot.configuration
    currentSnapshot = .tunnelFailed(
      error.engineFailure,
      configuration: previousConfiguration,
      sequence: sequence
    )
  }

  private func transitionToOff() {
    sequence &+= 1
    currentSnapshot = .off(sequence: sequence)
  }

  private func isStarting(_ sessionID: UUID) -> Bool {
    guard case .starting(let activeSessionID) = lifecycle else {
      return false
    }
    return activeSessionID == sessionID
  }

  private func ownsSession(_ sessionID: UUID) -> Bool {
    switch lifecycle {
    case .starting(let activeSessionID), .active(let activeSessionID):
      return activeSessionID == sessionID
    case .idle, .stopping, .failedOwned, .spent:
      return false
    }
  }
}
