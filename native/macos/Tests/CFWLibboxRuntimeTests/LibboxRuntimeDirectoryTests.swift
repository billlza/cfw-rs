import Darwin
import Foundation
import Testing

@testable import CFWLibboxRuntime

private func withTemporaryDirectory(
  _ body: (URL) throws -> Void
) throws {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent(
    "cfw-libbox-runtime-tests-\(UUID().uuidString)",
    isDirectory: true
  )
  try FileManager.default.createDirectory(
    at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
  defer { try? FileManager.default.removeItem(at: root) }
  try body(root)
}

private func permissions(at url: URL) throws -> mode_t {
  var metadata = stat()
  guard lstat(url.path, &metadata) == 0 else {
    throw CocoaError(.fileReadUnknown)
  }
  return metadata.st_mode & mode_t(0o7777)
}

@Test func runtimeDirectoriesArePrivateAndRoleSeparated() throws {
  try withTemporaryDirectory { root in
    let proxy = try LibboxRuntimeDirectories.prepare(
      container: root,
      role: .systemProxy
    )
    let tunnel = try LibboxRuntimeDirectories.prepare(
      container: root,
      role: .packetTunnel
    )

    #expect(proxy.base != tunnel.base)
    for directory in [
      proxy.base, proxy.working, proxy.temporary,
      tunnel.base, tunnel.working, tunnel.temporary,
    ] {
      #expect(try permissions(at: directory) == mode_t(0o700))
    }
    try proxy.validate()
    try tunnel.validate()
  }
}

@Test func runtimeDirectoryRejectsSymlinkedChild() throws {
  try withTemporaryDirectory { root in
    let base = root.appendingPathComponent("LibboxProxy", isDirectory: true)
    try FileManager.default.createDirectory(at: base, withIntermediateDirectories: false)
    let outside = root.appendingPathComponent("Outside", isDirectory: true)
    try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false)
    try FileManager.default.createSymbolicLink(
      at: base.appendingPathComponent("Working"),
      withDestinationURL: outside
    )

    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.prepare(container: root, role: .systemProxy)
    }
  }
}

@Test func firstProxyStartCanMaterializeThePrivateGroupLeaf() throws {
  try withTemporaryDirectory { root in
    let group = root.appendingPathComponent("FreshGroup", isDirectory: true)
    let prepared = try LibboxRuntimeDirectories.prepare(container: group, role: .systemProxy)
    for location in [group, prepared.base, prepared.working, prepared.temporary] {
      #expect(try permissions(at: location) == mode_t(0o700))
    }
    try prepared.validate()
  }
}

@Test func proxyContainerRejectsUnsafeRootsWithoutChangingThem() throws {
  try withTemporaryDirectory { root in
    let group = root.appendingPathComponent("Group")
    let link = root.appendingPathComponent("Link")
    let pipe = root.appendingPathComponent("Pipe")
    let file = root.appendingPathComponent("File")
    let missing = root.appendingPathComponent("Missing")
    try FileManager.default.createDirectory(at: group, withIntermediateDirectories: false)
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: root)
    try #require(mkfifo(pipe.path, 0o600) == 0)
    try Data("file".utf8).write(to: file)
    try #require(chmod(group.path, 0o755) == 0)
    for invalid in [group, link, file, pipe, missing.appendingPathComponent("Nested")] {
      #expect(throws: LibboxRuntimeError.self) {
        _ = try LibboxRuntimeDirectories.prepare(container: invalid, role: .systemProxy)
      }
    }
    #expect(try permissions(at: group) == mode_t(0o755))
    #expect(
      !FileManager.default.fileExists(atPath: root.appendingPathComponent("LibboxProxy").path))
    #expect(
      !FileManager.default.fileExists(atPath: group.appendingPathComponent("LibboxProxy").path))
    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.prepare(container: missing, role: .packetTunnel)
    }
    #expect(!FileManager.default.fileExists(atPath: missing.path))
  }
}

@Test func concurrentProxyStartsUseOnePrivateContainer() async throws {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
  defer {
    do { try FileManager.default.removeItem(at: root) } catch { Issue.record(error) }
  }
  let container = root.appendingPathComponent("Group")
  try await withThrowingTaskGroup(of: LibboxRuntimeDirectories.self) { group in
    for _ in 0..<8 {
      group.addTask {
        try LibboxRuntimeDirectories.prepare(container: container, role: .systemProxy)
      }
    }
    var directories: [LibboxRuntimeDirectories] = []
    for try await prepared in group { directories.append(prepared) }
    #expect(directories.count == 8)
    #expect(Set(directories.map(\.base)).count == 1)
    try #require(directories.first).validate()
  }
  #expect(try permissions(at: container) == mode_t(0o700))
}

@Test func proxyGroupMembershipRequiresAnExactGroupInTheEntitlementArray() {
  let group = "YKUPL7Z869.group.com.bill.clashformac"
  #expect(LibboxRuntimeDirectories.appGroupEntitlement([group] as CFArray, contains: group))
  for invalid: CFTypeRef? in [nil, group as CFString, [group + ".other"] as CFArray] {
    #expect(!LibboxRuntimeDirectories.appGroupEntitlement(invalid, contains: group))
  }
  #expect(!LibboxRuntimeDirectories.appGroupEntitlement([""] as CFArray, contains: ""))
}
