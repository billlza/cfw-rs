import Foundation

public enum GlobalAuthorityProofStatus: String, CaseIterable, Sendable {
  case registrationUnproven = "registration_unproven"
  case approvalUnproven = "approval_unproven"
  case identityUnproven = "identity_unproven"
  case availabilityUnproven = "availability_unproven"
  case compatibilityUnproven = "compatibility_unproven"
  case proven
}

public enum GlobalAuthorityGateError: Error, Equatable, Sendable {
  case proofMissing(GlobalAuthorityProofStatus)

  public static let stableCode = "global-authority-unavailable"
  public static let stableMessage =
    "Global Authority registration, approval, identity, availability, and protocol compatibility are not proven."
}

extension GlobalAuthorityGateError: LocalizedError {
  public var errorDescription: String? { Self.stableMessage }
}

public enum GlobalAuthorityReleaseGate {
  private static let lock = NSLock()
  private nonisolated(unsafe) static var authenticatedOperations = Set<UUID>()
  private static let maximumPendingProofs = 64

  /// Records one operation only after the caller completed its authenticated
  /// Authority XPC mutation. Proof is process-local, bounded and one-use.
  public static func recordAuthenticatedProof(
    for operationID: AuthorityIdentifier
  ) throws {
    try lock.withLock {
      guard authenticatedOperations.contains(operationID.rawValue)
        || authenticatedOperations.count < maximumPendingProofs
      else {
        throw GlobalAuthorityGateError.proofMissing(.availabilityUnproven)
      }
      authenticatedOperations.insert(operationID.rawValue)
    }
  }

  public static func requireStartAuthorization(
    for operationID: AuthorityIdentifier
  ) throws {
    #if CFW_GLOBAL_AUTHORITY_REQUIRED
      let proven = lock.withLock {
        authenticatedOperations.remove(operationID.rawValue) != nil
      }
      try validate(proven ? .proven : .availabilityUnproven)
    #else
      lock.withLock { authenticatedOperations.remove(operationID.rawValue) }
    #endif
  }

  /// Unscoped calls can never authorize a Release start. Kept as the negative
  /// gate probe used by release verification.
  public static func requireStartAuthorization() throws {
    #if CFW_GLOBAL_AUTHORITY_REQUIRED
      try validate(.availabilityUnproven)
    #endif
  }

  static func validate(_ status: GlobalAuthorityProofStatus) throws {
    guard status == .proven else {
      throw GlobalAuthorityGateError.proofMissing(status)
    }
  }
}
