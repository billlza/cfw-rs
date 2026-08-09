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
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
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

private func createPrivateDirectory(at url: URL) throws {
  try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
  guard chmod(url.path, mode_t(0o700)) == 0 else {
    throw CocoaError(.fileWriteUnknown)
  }
}

private actor AsyncStartGate {
  private let participantCount: Int
  private var waiters: [CheckedContinuation<Void, Never>] = []

  init(participantCount: Int) {
    self.participantCount = participantCount
  }

  func wait() async {
    await withCheckedContinuation { continuation in
      waiters.append(continuation)
      guard waiters.count == participantCount else { return }
      let ready = waiters
      waiters.removeAll(keepingCapacity: false)
      for waiter in ready {
        waiter.resume()
      }
    }
  }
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

@Test func systemProxyCreatesAMissingPrivateContainerWithoutRecursiveFallback() throws {
  try withTemporaryDirectory { root in
    let container = root.appendingPathComponent("FreshContainer", isDirectory: true)
    let directories = try LibboxRuntimeDirectories.preparePrivateContainer(
      container: container,
      role: .systemProxy
    )

    for directory in [container, directories.base, directories.working, directories.temporary] {
      #expect(try permissions(at: directory) == mode_t(0o700))
    }
    let repeated = try LibboxRuntimeDirectories.preparePrivateContainer(
      container: container,
      role: .systemProxy
    )
    #expect(repeated == directories)
  }
}

@Test func systemProxyRejectsSymlinkedOrNonDirectoryContainerRoots() throws {
  try withTemporaryDirectory { root in
    let outside = root.appendingPathComponent("Outside", isDirectory: true)
    try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false)
    let symlink = root.appendingPathComponent("Symlink", isDirectory: true)
    try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: outside)

    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.preparePrivateContainer(
        container: symlink,
        role: .systemProxy
      )
    }
    #expect(
      !FileManager.default.fileExists(
        atPath: outside.appendingPathComponent("LibboxProxy").path
      )
    )

    let regularFile = root.appendingPathComponent("RegularFile", isDirectory: false)
    try Data("not-a-directory".utf8).write(to: regularFile)
    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.preparePrivateContainer(
        container: regularFile,
        role: .systemProxy
      )
    }

    let fifo = root.appendingPathComponent("FIFO", isDirectory: false)
    guard mkfifo(fifo.path, mode_t(0o600)) == 0 else {
      throw CocoaError(.fileWriteUnknown)
    }
    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.preparePrivateContainer(
        container: fifo,
        role: .systemProxy
      )
    }
  }
}

@Test func systemProxyDoesNotMutateAnExistingUnsafeContainerRoot() throws {
  try withTemporaryDirectory { root in
    let container = root.appendingPathComponent("UnsafeContainer", isDirectory: true)
    try FileManager.default.createDirectory(at: container, withIntermediateDirectories: false)
    guard chmod(container.path, mode_t(0o755)) == 0 else {
      throw CocoaError(.fileWriteUnknown)
    }

    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.preparePrivateContainer(
        container: container,
        role: .systemProxy
      )
    }
    #expect(try permissions(at: container) == mode_t(0o755))
    #expect(
      !FileManager.default.fileExists(
        atPath: container.appendingPathComponent("LibboxProxy").path
      )
    )
  }
}

@Test func systemProxyRejectsEveryNonDirectoryRuntimeBaseWithoutFollowingIt() throws {
  try withTemporaryDirectory { root in
    let outside = root.appendingPathComponent("Outside", isDirectory: true)
    try createPrivateDirectory(at: outside)

    let symlinkContainer = root.appendingPathComponent("SymlinkContainer", isDirectory: true)
    try createPrivateDirectory(at: symlinkContainer)
    try FileManager.default.createSymbolicLink(
      at: symlinkContainer.appendingPathComponent("LibboxProxy"),
      withDestinationURL: outside
    )
    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.preparePrivateContainer(
        container: symlinkContainer,
        role: .systemProxy
      )
    }
    #expect(!FileManager.default.fileExists(atPath: outside.appendingPathComponent("Working").path))

    let fileContainer = root.appendingPathComponent("FileContainer", isDirectory: true)
    try createPrivateDirectory(at: fileContainer)
    try Data("not-a-directory".utf8).write(
      to: fileContainer.appendingPathComponent("LibboxProxy")
    )
    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.preparePrivateContainer(
        container: fileContainer,
        role: .systemProxy
      )
    }

    let fifoContainer = root.appendingPathComponent("FIFOContainer", isDirectory: true)
    try createPrivateDirectory(at: fifoContainer)
    let fifo = fifoContainer.appendingPathComponent("LibboxProxy")
    guard mkfifo(fifo.path, mode_t(0o600)) == 0 else {
      throw CocoaError(.fileWriteUnknown)
    }
    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.preparePrivateContainer(
        container: fifoContainer,
        role: .systemProxy
      )
    }
  }
}

@Test func systemProxyDoesNotRecursivelyCreateMissingContainerParents() throws {
  try withTemporaryDirectory { root in
    let parent = root.appendingPathComponent("MissingParent", isDirectory: true)
    let container = parent.appendingPathComponent("Container", isDirectory: true)
    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.preparePrivateContainer(
        container: container,
        role: .systemProxy
      )
    }
    #expect(!FileManager.default.fileExists(atPath: parent.path))
  }
}

@Test func concurrentSystemProxyContainerPreparationConverges() async throws {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent(
    "cfw-libbox-runtime-concurrency-\(UUID().uuidString)",
    isDirectory: true
  )
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
  defer { try? FileManager.default.removeItem(at: root) }
  let container = root.appendingPathComponent("ConcurrentContainer", isDirectory: true)
  let gate = AsyncStartGate(participantCount: 8)
  let directories = try await withThrowingTaskGroup(
    of: LibboxRuntimeDirectories.self,
    returning: [LibboxRuntimeDirectories].self
  ) { group in
    for _ in 0..<8 {
      group.addTask {
        await gate.wait()
        return try LibboxRuntimeDirectories.preparePrivateContainer(
          container: container,
          role: .systemProxy
        )
      }
    }
    var values: [LibboxRuntimeDirectories] = []
    for try await value in group {
      values.append(value)
    }
    return values
  }
  #expect(Set(directories.map(\.base)).count == 1)
  let prepared = try #require(directories.first)
  try prepared.validate()
  for directory in [container, prepared.base, prepared.working, prepared.temporary] {
    #expect(try permissions(at: directory) == mode_t(0o700))
  }
}

@Test func packetTunnelDoesNotCreateAMissingContainerRoot() throws {
  try withTemporaryDirectory { root in
    let missing = root.appendingPathComponent("Missing", isDirectory: true)
    #expect(throws: LibboxRuntimeError.self) {
      _ = try LibboxRuntimeDirectories.prepare(container: missing, role: .packetTunnel)
    }
    #expect(!FileManager.default.fileExists(atPath: missing.path))
  }
}

@Test func appGroupMembershipRequiresAnExactNonemptyEntitlement() {
  let expected = "YKUPL7Z869.group.com.bill.clashformac"
  #expect(
    LibboxRuntimeDirectories.appGroupEntitlement(
      [expected] as CFArray,
      contains: expected
    )
  )
  #expect(
    !LibboxRuntimeDirectories.appGroupEntitlement(
      ["YKUPL7Z869.group.com.bill.clashformac.other"] as CFArray,
      contains: expected
    )
  )
  #expect(!LibboxRuntimeDirectories.appGroupEntitlement(nil, contains: expected))
  #expect(
    !LibboxRuntimeDirectories.appGroupEntitlement(
      expected as CFString,
      contains: expected
    )
  )
  #expect(
    !LibboxRuntimeDirectories.appGroupEntitlement(
      [expected] as CFArray,
      contains: ""
    )
  )
}
