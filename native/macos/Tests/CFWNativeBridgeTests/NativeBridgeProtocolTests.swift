import CFWSharedProtocol
import Foundation
import Testing

@testable import CFWNativeBridge

@Test func malformedBridgeRequestFailsClosed() throws {
  #expect(throws: (any Error).self) {
    try NativeBridgeProtocolCodec.decodeRequest(Data("{}".utf8))
  }
}

@Test func nativeBridgeRequestEnforcesExactWireBound() {
  let maximum = NativeBridgeProtocolConstants.maximumRequestBytes
  #expect(throws: NativeBridgeProtocolError.malformedEnvelope) {
    try NativeBridgeProtocolCodec.decodeRequest(Data(repeating: 0x20, count: maximum))
  }
  #expect(
    throws: NativeBridgeProtocolError.messageTooLarge(
      actual: maximum + 1,
      maximum: maximum
    )
  ) {
    try NativeBridgeProtocolCodec.decodeRequest(Data(repeating: 0x20, count: maximum + 1))
  }
}

@Test func nativeFailureMessageEnforcesExactSafeWireBound() throws {
  let maximum = String(
    repeating: "a",
    count: NativeBridgeProtocolConstants.maximumFailureMessageBytes
  )
  let valid = NativeResponseEnvelope(
    requestID: nil,
    failure: NativeBridgeFailure(code: .unavailable, message: maximum)
  )
  let encoded = try NativeBridgeProtocolCodec.encodeResponse(valid)
  #expect(try JSONDecoder().decode(NativeResponseEnvelope.self, from: encoded) == valid)
  #expect(valid.failure?.message == NativeBridgeErrorCode.unavailable.stableMessage)

  let oversized = Data(
    "{\"code\":\"unavailable\",\"message\":\"\(maximum)a\"}".utf8
  )
  #expect(throws: NativeBridgeProtocolError.invalidResponse) {
    try JSONDecoder().decode(NativeBridgeFailure.self, from: oversized)
  }
  let controlled = Data(
    "{\"code\":\"unavailable\",\"message\":\"unsafe\\u0000message\"}".utf8
  )
  #expect(throws: NativeBridgeProtocolError.invalidResponse) {
    try JSONDecoder().decode(NativeBridgeFailure.self, from: controlled)
  }
}

private let requestID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private let installationID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let credentialID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

private func decode(_ json: String) throws -> NativeRequestEnvelope {
  try NativeBridgeProtocolCodec.decodeRequest(Data(json.utf8))
}

private func contractFixture(_ name: String) throws -> Data {
  var root = URL(fileURLWithPath: #filePath)
  for _ in 0..<5 {
    root.deleteLastPathComponent()
  }
  return try Data(
    contentsOf:
      root
      .appendingPathComponent("contracts/native-bridge-v10", isDirectory: true)
      .appendingPathComponent(name)
  )
}

@Test func nativeCredentialRebindMatchesCrossLanguageFixture() throws {
  let data = try contractFixture("credential-rebind-request.json")
  let decoded = try NativeBridgeProtocolCodec.decodeRequest(data)
  guard case .rebindProfileCredentials(let request) = decoded.command else {
    Issue.record("wrong rebind opcode")
    return
  }
  #expect(request.previousAudience.profileID == request.audience.profileID)
  #expect(request.slots.count == 1)
  #expect(request.slots[0].jsonPointer == "/outbounds/0/password")
  #expect(request.slots[0].reference.kind == .trojanPassword)
  #expect(
    try JSONDecoder().decode(NativeRequestEnvelope.self, from: JSONEncoder().encode(decoded))
      == decoded)
}

@Test func nativeCredentialReceiptResponseMatchesCrossLanguageFixture() throws {
  let profileID = try #require(UUID(uuidString: "abcdefab-cdef-4abc-8def-abcdefabcdef"))
  let requestID = try #require(UUID(uuidString: "11111111-2222-4333-8444-555555555555"))
  let audience = CredentialAudience(
    profileID: profileID,
    profileDigest: try SHA256Digest(hex: String(repeating: "ab", count: 32))
  )
  let response = NativeResponseEnvelope(
    requestID: requestID,
    result: .credentialReceipt(NativeCredentialReceipt(audience: audience))
  )
  let encoded = try NativeBridgeProtocolCodec.encodeResponse(response)
  let fixture = try contractFixture("credential-receipt-response.json")

  #expect(encoded + Data([0x0A]) == fixture)
  #expect(try JSONDecoder().decode(NativeResponseEnvelope.self, from: fixture) == response)
}

@Test func validMinimalQueryRequestIsAccepted() throws {
  let request = try decode(
    """
    {"schema_version":10,"request_id":"\(requestID)","command":{"opcode":"query_status"}}
    """
  )
  #expect(request.requestID.uuidString.lowercased() == requestID)
}

@Test func networkAuthorizationCommandsReachTheNativeDispatcherWithoutPayload() throws {
  for command in [NativeBridgeCommand.authorizeSystemProxy, .authorizeSystemProxyRestoration] {
    let original = NativeRequestEnvelope(command: command)
    let decoded = try NativeBridgeProtocolCodec.decodeRequest(JSONEncoder().encode(original))
    #expect(decoded == original)
  }
}

@Test func nativeBridgeV6RequestIsRejectedAfterMaintenanceTransactionExpansion() {
  #expect(throws: NativeBridgeProtocolError.unsupportedSchemaVersion(6)) {
    try decode(
      """
      {"schema_version":6,"request_id":"\(requestID)","command":{"opcode":"query_status"}}
      """
    )
  }
}

@Test func nativeBridgeV4RequestRemainsRejected() {
  #expect(throws: NativeBridgeProtocolError.unsupportedSchemaVersion(4)) {
    try decode(
      """
      {"schema_version":4,"request_id":"\(requestID)","command":{"opcode":"query_status"}}
      """
    )
  }
}

@Test func nativeBridgeV9RequestIsRejectedAfterExplicitStartModeWasAdded() {
  #expect(throws: NativeBridgeProtocolError.unsupportedSchemaVersion(9)) {
    try decode(
      """
      {"schema_version":9,"request_id":"\(requestID)","command":{"opcode":"query_status"}}
      """
    )
  }
}

@Test func unknownEnvelopeCommandAndNestedKeysAreRejected() {
  #expect(throws: (any Error).self) {
    try decode(
      """
      {"schema_version":10,"request_id":"\(requestID)","command":{"opcode":"query_status"},"unexpected":true}
      """
    )
  }
  #expect(throws: (any Error).self) {
    try decode(
      """
      {"schema_version":10,"request_id":"\(requestID)","command":{"opcode":"query_status","unexpected":true}}
      """
    )
  }
  #expect(throws: (any Error).self) {
    try decode(
      """
      {"schema_version":10,"request_id":"\(requestID)","command":{"opcode":"stop_system_proxy","payload":{"context":{"installation_id":"\(installationID)","config_epoch":1,"generation":1,"unexpected":true}}}}
      """
    )
  }
  #expect(throws: (any Error).self) {
    try decode(
      """
      {"schema_version":10,"request_id":"\(requestID)","command":{"opcode":"preview_credential_garbage_collection","payload":{"request":{"snapshot_digest":"\(String(repeating: "ab", count: 32))","catalog":[{"audience":{"profile_id":"\(requestID)","profile_digest":"\(String(repeating: "ee", count: 32))"},"references":[{"id":"\(credentialID)","kind":"trojan_password","unexpected":true}]}]}}}}
      """
    )
  }
}

@Test func nativeBridgeV10ContractFixturesDecodeInSwift() throws {
  let query = try NativeBridgeProtocolCodec.decodeRequest(
    contractFixture("query-request.json")
  )
  guard case .queryStatus = query.command else {
    Issue.record("query fixture decoded as the wrong command")
    return
  }

  let maintenance = try NativeBridgeProtocolCodec.decodeRequest(
    contractFixture("maintenance-request.json")
  )
  guard
    case .maintainCurrentServices(.unregisterInstalled40019ProxyAgent) =
      maintenance.command
  else {
    Issue.record("maintenance fixture decoded as the wrong command")
    return
  }
  let maintenanceResponse = try JSONDecoder().decode(
    NativeResponseEnvelope.self,
    from: contractFixture("maintenance-response.json")
  )
  guard case .serviceMaintenance(let maintenanceResult) = maintenanceResponse.result else {
    Issue.record("maintenance response fixture decoded as the wrong result")
    return
  }
  #expect(maintenanceResult.action == .unregisterInstalled40019ProxyAgent)
  #expect(maintenanceResult.engineStatus == .off)
  #expect(
    maintenanceResult.offProofProfile == .installed40019EngineV5AuthorityV10)
  #expect(maintenanceResult.proxyAgent == .notRegistered)
  #expect(maintenanceResult.globalAuthority == .enabled)

  let recovery = try NativeBridgeProtocolCodec.decodeRequest(
    contractFixture("recovery-maintenance-request.json")
  )
  guard
    case .maintainCurrentServices(.recoverInstalled40019GlobalAuthority) =
      recovery.command
  else {
    Issue.record("recovery maintenance fixture decoded as the wrong command")
    return
  }
  let recoveryResponse = try JSONDecoder().decode(
    NativeResponseEnvelope.self,
    from: contractFixture("recovery-maintenance-response.json")
  )
  guard case .serviceMaintenance(let recoveryResult) = recoveryResponse.result else {
    Issue.record("recovery maintenance response fixture decoded as the wrong result")
    return
  }
  #expect(recoveryResult.action == .recoverInstalled40019GlobalAuthority)
  #expect(recoveryResult.engineStatus == .off)
  #expect(
    recoveryResult.offProofProfile == .installed40019RecoveryCurrentAuthorityV11)
  #expect(recoveryResult.proxyAgent == .notRegistered)
  #expect(recoveryResult.globalAuthority == .notRegistered)

  let request = try NativeBridgeProtocolCodec.decodeRequest(
    contractFixture("gc-preview-request.json")
  )
  guard case .previewCredentialGarbageCollection(let preview) = request.command else {
    Issue.record("GC fixture decoded as the wrong command")
    return
  }
  #expect(preview.snapshotDigest.hex == String(repeating: "ab", count: 32))
  #expect(preview.catalog.count == 1)
  #expect(
    preview.catalog[0].references.map(\.kind) == [
      .anytlsPassword, .tuicUUID, .tuicPassword,
    ])

  let response = try JSONDecoder().decode(
    NativeResponseEnvelope.self,
    from: contractFixture("gc-preview-response.json")
  )
  guard case .credentialGarbageCollectionPreview(let result) = response.result else {
    Issue.record("GC response fixture decoded as the wrong result")
    return
  }
  #expect(result.orphanCount == 1)
  #expect(result.vaultRevision.uuidString.lowercased() == "cccccccc-cccc-4ccc-8ccc-cccccccccccc")

  let conflict = try JSONDecoder().decode(
    NativeResponseEnvelope.self,
    from: contractFixture("endpoint-conflict-response.json")
  )
  #expect(conflict.result == nil)
  #expect(conflict.failure?.code == .controllerEndpointInUse)
  #expect(
    conflict.failure?.message == NativeBridgeErrorCode.controllerEndpointInUse.stableMessage)
}

@Test func nativePublicQueryJSONMatchesCurrentCrossLanguageContract() throws {
  let fixture = try contractFixture("query-request.json")
  let request = try NativeBridgeProtocolCodec.decodeRequest(fixture)
  let encoded = try JSONEncoder().encode(request)
  #expect(try NativeBridgeProtocolCodec.decodeRequest(encoded) == request)

  let expected = try #require(JSONSerialization.jsonObject(with: fixture) as? [String: Any])
  var actual = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
  let encodedRequestID = try #require(actual["request_id"] as? String)
  actual["request_id"] = encodedRequestID.lowercased()
  #expect(NSDictionary(dictionary: actual) == NSDictionary(dictionary: expected))
}

@Test func systemProxyCutoverMatchesRustAndSwiftContracts() throws {
  let bytes = try contractFixture("cutover-preflight-request.json")
  let envelope = try NativeBridgeProtocolCodec.decodeRequest(bytes)
  guard case .preflightCutover(let request) = envelope.command else {
    Issue.record("Wrong preflight command")
    return
  }
  #expect(request.target == .systemProxy)
  #expect(request.systemProxyRequest.mode == .systemProxy)
  #expect(request.tunnelRequest.mode == .tunnel)
  #expect(try NativeBridgeProtocolCodec.decodeRequest(JSONEncoder().encode(envelope)) == envelope)
  let attestation = try CutoverPreflightAttestation(
    attestationID: #require(UUID(uuidString: "55555555-5555-4555-8555-555555555555")),
    target: request.target,
    context: request.systemProxyRequest.context,
    systemProxyConfigDigest: request.systemProxyRequest.configDigest,
    tunnelConfigDigest: request.tunnelRequest.configDigest,
    credentialAudience: request.systemProxyRequest.credentialAudience,
    credentialReferences: [],
    validForMillis: CutoverPreflightAttestation.maximumValidityMilliseconds)
  let reply = NativeResponseEnvelope(
    requestID: envelope.requestID, result: .cutoverPreflight(.ready(attestation)))
  let expected = try contractFixture("cutover-preflight-response.json")
  #expect(try NativeBridgeProtocolCodec.encodeResponse(reply) + Data([0x0A]) == expected)
  #expect(try JSONDecoder().decode(NativeResponseEnvelope.self, from: expected) == reply)
  let camelCase = String(decoding: bytes, as: UTF8.self).replacingOccurrences(
    of: #""target":"system_proxy""#, with: #""target":"systemProxy""#)
  #expect(throws: (any Error).self) { try decode(camelCase) }
}

@Test func onlyTunnelCutoverCanEncodeOrDecodeExtensionApproval() throws {
  let request = try preflightRequest()
  func approval(_ target: EngineMode) -> CutoverPreflightOutcome {
    .awaitingApproval(
      target: target,
      context: request.systemProxyRequest.context,
      systemProxyConfigDigest: request.systemProxyRequest.configDigest,
      tunnelConfigDigest: request.tunnelRequest.configDigest,
      credentialAudience: request.systemProxyRequest.credentialAudience)
  }
  let valid = try JSONEncoder().encode(approval(.tunnel))
  #expect(try JSONDecoder().decode(CutoverPreflightOutcome.self, from: valid) == approval(.tunnel))
  #expect(throws: NativeBridgeProtocolError.invalidResponse) {
    try JSONEncoder().encode(approval(.systemProxy))
  }
  let invalid = String(decoding: valid, as: UTF8.self)
    .replacingOccurrences(of: #""target":"tunnel""#, with: #""target":"system_proxy""#)
  #expect(throws: NativeBridgeProtocolError.invalidResponse) {
    try JSONDecoder().decode(CutoverPreflightOutcome.self, from: Data(invalid.utf8))
  }
}
