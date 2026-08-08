import Foundation
import Testing

@testable import CFWSharedProtocol

private let firstCredentialReference = CredentialReference(
  id: UUID(uuidString: "11111111-1111-4111-8111-111111111111")!,
  kind: .trojanPassword
)
private let secondCredentialReference = CredentialReference(
  id: UUID(uuidString: "22222222-2222-4222-8222-222222222222")!,
  kind: .trojanPassword
)

@Test func credentialProvisionWireRequiresCanonicalReferenceOrder() throws {
  let request = try CredentialProvisionRequest(
    audience: try testCredentialAudience(),
    requiredReferences: [firstCredentialReference, secondCredentialReference],
    entries: [
      try CredentialProvisionEntry(
        reference: firstCredentialReference,
        secret: "first-dummy-secret"
      ),
      try CredentialProvisionEntry(
        reference: secondCredentialReference,
        secret: "second-dummy-secret"
      ),
    ]
  )
  let envelope = NativeRequestEnvelope(
    requestID: UUID(uuidString: "33333333-3333-4333-8333-333333333333")!,
    command: .provisionCredentials(request)
  )
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  let encoded = try encoder.encode(envelope)

  #expect(try NativeBridgeProtocolCodec.decodeRequest(encoded) == envelope)

  var root = try #require(
    JSONSerialization.jsonObject(with: encoded) as? [String: Any]
  )
  var command = try #require(root["command"] as? [String: Any])
  var payload = try #require(command["payload"] as? [String: Any])
  var decodedRequest = try #require(payload["request"] as? [String: Any])
  decodedRequest["entries"] = Array(
    try #require(decodedRequest["entries"] as? [Any]).reversed()
  )
  payload["request"] = decodedRequest
  command["payload"] = payload
  root["command"] = command
  let reversed = try JSONSerialization.data(
    withJSONObject: root,
    options: [.sortedKeys, .withoutEscapingSlashes]
  )

  #expect(throws: NativeBridgeProtocolError.invalidCredentialSlot) {
    try NativeBridgeProtocolCodec.decodeRequest(reversed)
  }
}

@Test func nativeCredentialReceiptUsesCanonicalProfileIdentityWireFormat() throws {
  let audience = try testCredentialAudience()
  let receipt = NativeCredentialReceipt(audience: audience)
  let envelope = NativeResponseEnvelope(
    requestID: UUID(uuidString: "33333333-3333-4333-8333-333333333333")!,
    result: .credentialReceipt(receipt)
  )
  let encoded = try NativeBridgeProtocolCodec.encodeResponse(envelope)
  var root = try #require(
    JSONSerialization.jsonObject(with: encoded) as? [String: Any]
  )
  var result = try #require(root["result"] as? [String: Any])
  var value = try #require(result["value"] as? [String: Any])

  #expect(value["profile_id"] as? String == "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
  #expect(try JSONDecoder().decode(NativeResponseEnvelope.self, from: encoded) == envelope)

  value["profile_id"] = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
  result["value"] = value
  root["result"] = result
  let uppercase = try JSONSerialization.data(
    withJSONObject: root,
    options: [.sortedKeys, .withoutEscapingSlashes]
  )
  #expect(throws: NativeBridgeProtocolError.invalidContext) {
    try JSONDecoder().decode(NativeResponseEnvelope.self, from: uppercase)
  }

  value["profile_id"] = "not-a-uuid"
  result["value"] = value
  root["result"] = result
  let malformed = try JSONSerialization.data(
    withJSONObject: root,
    options: [.sortedKeys, .withoutEscapingSlashes]
  )
  #expect(throws: NativeBridgeProtocolError.invalidContext) {
    try JSONDecoder().decode(NativeResponseEnvelope.self, from: malformed)
  }
}
