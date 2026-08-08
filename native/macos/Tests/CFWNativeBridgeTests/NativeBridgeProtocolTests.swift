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
      .appendingPathComponent("contracts/native-bridge-v5", isDirectory: true)
      .appendingPathComponent(name)
  )
}

@Test func validMinimalQueryRequestIsAccepted() throws {
  let request = try decode(
    """
    {"schema_version":5,"request_id":"\(requestID)","command":{"opcode":"query_status"}}
    """
  )
  #expect(request.requestID.uuidString.lowercased() == requestID)
}

@Test func nativeBridgeV4RequestIsRejectedAfterTheRouteIdentityMigration() {
  #expect(throws: NativeBridgeProtocolError.unsupportedSchemaVersion(4)) {
    try decode(
      """
      {"schema_version":4,"request_id":"\(requestID)","command":{"opcode":"query_status"}}
      """
    )
  }
}

@Test func unknownEnvelopeCommandAndNestedKeysAreRejected() {
  #expect(throws: (any Error).self) {
    try decode(
      """
      {"schema_version":5,"request_id":"\(requestID)","command":{"opcode":"query_status"},"unexpected":true}
      """
    )
  }
  #expect(throws: (any Error).self) {
    try decode(
      """
      {"schema_version":5,"request_id":"\(requestID)","command":{"opcode":"query_status","unexpected":true}}
      """
    )
  }
  #expect(throws: (any Error).self) {
    try decode(
      """
      {"schema_version":5,"request_id":"\(requestID)","command":{"opcode":"stop_system_proxy","payload":{"context":{"installation_id":"\(installationID)","config_epoch":1,"generation":1,"unexpected":true}}}}
      """
    )
  }
  #expect(throws: (any Error).self) {
    try decode(
      """
      {"schema_version":5,"request_id":"\(requestID)","command":{"opcode":"preview_credential_garbage_collection","payload":{"request":{"snapshot_digest":"\(String(repeating: "ab", count: 32))","catalog":[{"audience":{"profile_id":"\(requestID)","profile_digest":"\(String(repeating: "ee", count: 32))"},"references":[{"id":"\(credentialID)","kind":"trojan_password","unexpected":true}]}]}}}}
      """
    )
  }
}

@Test func nativeBridgeV5ContractFixturesDecodeInSwift() throws {
  let query = try NativeBridgeProtocolCodec.decodeRequest(
    contractFixture("query-request.json")
  )
  guard case .queryStatus = query.command else {
    Issue.record("query fixture decoded as the wrong command")
    return
  }

  let request = try NativeBridgeProtocolCodec.decodeRequest(
    contractFixture("gc-preview-request.json")
  )
  guard case .previewCredentialGarbageCollection(let preview) = request.command else {
    Issue.record("GC fixture decoded as the wrong command")
    return
  }
  #expect(preview.snapshotDigest.hex == String(repeating: "ab", count: 32))
  #expect(preview.catalog.count == 1)
  #expect(preview.catalog[0].references.count == 1)

  let cutoverFixture = try contractFixture("cutover-preflight-request.json")
  let cutover = try NativeBridgeProtocolCodec.decodeRequest(cutoverFixture)
  guard case .preflightCutover(let preflight) = cutover.command else {
    Issue.record("cutover fixture decoded as the wrong command")
    return
  }
  #expect(preflight.target == .systemProxy)
  #expect(preflight.systemProxyRequest.tunnelOptions == nil)
  #expect(preflight.tunnelRequest.tunnelOptions != nil)

  let encodedPreflight = try JSONEncoder().encode(preflight)
  let encodedPreflightObject = try #require(
    JSONSerialization.jsonObject(with: encodedPreflight) as? [String: Any]
  )
  #expect(encodedPreflightObject["target"] as? String == "system_proxy")

  let noncanonicalCutoverObject = try #require(
    JSONSerialization.jsonObject(
      with: cutoverFixture,
      options: [.mutableContainers]
    ) as? NSMutableDictionary
  )
  let noncanonicalCommand = try #require(
    noncanonicalCutoverObject["command"] as? NSMutableDictionary
  )
  let noncanonicalPayload = try #require(
    noncanonicalCommand["payload"] as? NSMutableDictionary
  )
  let noncanonicalRequest = try #require(
    noncanonicalPayload["request"] as? NSMutableDictionary
  )
  noncanonicalRequest["target"] = "systemProxy"
  let noncanonicalCutover = try JSONSerialization.data(
    withJSONObject: noncanonicalCutoverObject
  )
  #expect(throws: (any Error).self) {
    try NativeBridgeProtocolCodec.decodeRequest(noncanonicalCutover)
  }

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

  let receiptResponse = try JSONDecoder().decode(
    NativeResponseEnvelope.self,
    from: contractFixture("credential-receipt-response.json")
  )
  guard case .credentialReceipt(let receipt) = receiptResponse.result else {
    Issue.record("credential receipt fixture decoded as the wrong result")
    return
  }
  #expect(receipt.profileID.uuidString.lowercased() == "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
  #expect(receipt.profileDigest.hex == String(repeating: "ab", count: 32))

  let cutoverResponseFixture = try contractFixture("cutover-preflight-response.json")
  let cutoverResponse = try JSONDecoder().decode(
    NativeResponseEnvelope.self,
    from: cutoverResponseFixture
  )
  guard case .cutoverPreflight(.ready(let attestation)) = cutoverResponse.result else {
    Issue.record("cutover response fixture decoded as the wrong result")
    return
  }
  #expect(attestation.target == .systemProxy)
  #expect(attestation.credentialReferences.isEmpty)

  let encodedAttestation = try JSONEncoder().encode(attestation)
  let encodedAttestationObject = try #require(
    JSONSerialization.jsonObject(with: encodedAttestation) as? [String: Any]
  )
  #expect(encodedAttestationObject["target"] as? String == "system_proxy")

  let noncanonicalResponseObject = try #require(
    JSONSerialization.jsonObject(
      with: cutoverResponseFixture,
      options: [.mutableContainers]
    ) as? NSMutableDictionary
  )
  let noncanonicalResult = try #require(
    noncanonicalResponseObject["result"] as? NSMutableDictionary
  )
  let noncanonicalOutcome = try #require(
    noncanonicalResult["value"] as? NSMutableDictionary
  )
  let noncanonicalAttestation = try #require(
    noncanonicalOutcome["attestation"] as? NSMutableDictionary
  )
  noncanonicalAttestation["target"] = "systemProxy"
  let noncanonicalResponse = try JSONSerialization.data(
    withJSONObject: noncanonicalResponseObject
  )
  #expect(throws: (any Error).self) {
    try JSONDecoder().decode(NativeResponseEnvelope.self, from: noncanonicalResponse)
  }

  let awaitingApproval = CutoverPreflightOutcome.awaitingApproval(
    target: .tunnel,
    context: attestation.context,
    systemProxyConfigDigest: attestation.systemProxyConfigDigest,
    tunnelConfigDigest: attestation.tunnelConfigDigest,
    credentialAudience: attestation.credentialAudience
  )
  let encodedAwaitingApproval = try JSONEncoder().encode(awaitingApproval)
  let encodedAwaitingApprovalObject = try #require(
    JSONSerialization.jsonObject(with: encodedAwaitingApproval) as? [String: Any]
  )
  #expect(encodedAwaitingApprovalObject["target"] as? String == "tunnel")
  #expect(
    try JSONDecoder().decode(
      CutoverPreflightOutcome.self,
      from: encodedAwaitingApproval
    ) == awaitingApproval
  )

  let invalidSystemProxyApproval = CutoverPreflightOutcome.awaitingApproval(
    target: .systemProxy,
    context: attestation.context,
    systemProxyConfigDigest: attestation.systemProxyConfigDigest,
    tunnelConfigDigest: attestation.tunnelConfigDigest,
    credentialAudience: attestation.credentialAudience
  )
  #expect(throws: NativeBridgeProtocolError.invalidResponse) {
    try JSONEncoder().encode(invalidSystemProxyApproval)
  }
}

@Test func nativePublicQueryJSONContractIsUnchanged() throws {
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
