import Darwin
import Foundation
import Testing

@testable import CFWSharedProtocol

// Opening a named pipe for reading waits until another program opens it for
// writing, before the caller can look at what it opened. A pipe in the place
// of a state file or directory is refused at once, as a symbolic link is, and
// the descriptors handed out still block as they did before.

private final class Finished<T: Sendable>: @unchecked Sendable {
  private let lock = NSLock()
  private var result: Result<T, any Error>?
  let signal = DispatchSemaphore(value: 0)

  func record(_ outcome: Result<T, any Error>) {
    lock.withLock { result = outcome }
    signal.signal()
  }

  var outcome: Result<T, any Error>? { lock.withLock { result } }
}

/// Runs `body` on a thread of its own and returns its outcome when it ends
/// within five seconds. When it waits instead, the pipe is opened for reading
/// and writing, which ends a waiting open, and the result is nil, so the test
/// fails instead of hanging the run.
private func outcomeWithoutWaiting<T: Sendable>(
  releasing pipe: URL,
  _ body: @escaping @Sendable () throws -> T
) -> Result<T, any Error>? {
  let finished = Finished<T>()
  Thread { finished.record(Result { try body() }) }.start()
  if finished.signal.wait(timeout: .now() + 5) == .success {
    return finished.outcome
  }
  let writer = open(pipe.path, O_RDWR | O_NONBLOCK)
  if finished.signal.wait(timeout: .now() + 5) == .timedOut {
    Issue.record("the open still waits after the pipe got a writer")
  }
  if writer >= 0 { close(writer) }
  return nil
}

private func scratchDirectory(_ label: String) -> URL {
  FileManager.default.temporaryDirectory.appendingPathComponent(
    "cfw-\(label)-\(UUID().uuidString)",
    isDirectory: true
  )
}

private func tunnelDescriptor(generation: UInt64) throws -> ConfigurationDescriptor {
  try ConfigurationDescriptor(
    slot: .tunnel,
    tunnelOptions: TunnelNetworkOptions(ipv6Enabled: true),
    credentialAudience: try testCredentialAudience(),
    installationID: try #require(UUID(uuidString: "11111111-1111-4111-8111-111111111111")),
    epoch: 1,
    generation: generation,
    byteCount: 2,
    sha256: SHA256Digest(hex: String(repeating: "00", count: 32))
  )
}

@Test func aPipeInPlaceOfAStateFileIsRefusedAtOnce() throws {
  let root = scratchDirectory("pipe-file")
  defer { removeEngineProtocolTestDirectory(root) }
  let directoryFD = try SecureAppGroupFileSystem.createAndOpenPrivateDirectory(at: root)
  defer { Darwin.close(directoryFD) }
  let pipe = root.appendingPathComponent("engine.json")
  try #require(mkfifo(pipe.path, 0o600) == 0)

  let outcome = try #require(
    outcomeWithoutWaiting(releasing: pipe) {
      try SecureAppGroupFileSystem.openPrivateRegularFile(
        in: directoryFD,
        named: "engine.json",
        flags: O_RDONLY
      )
    },
    "opening the state file waited on the pipe"
  )
  #expect(throws: AppGroupFileSecurityError.invalidFileType) { try outcome.get() }
}

@Test func aPipeInPlaceOfAStateDirectoryIsRefusedAtOnce() throws {
  let parent = scratchDirectory("pipe-directory")
  defer { removeEngineProtocolTestDirectory(parent) }
  try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false)
  let pipe = parent.appendingPathComponent("ProviderState")
  try #require(mkfifo(pipe.path, 0o600) == 0)

  let opened = try #require(
    outcomeWithoutWaiting(releasing: pipe) {
      try SecureAppGroupFileSystem.openPrivateDirectory(at: pipe)
    },
    "opening the state directory waited on the pipe"
  )
  #expect(throws: AppGroupFileSecurityError.invalidDirectoryType) { try opened.get() }
  let created = try #require(
    outcomeWithoutWaiting(releasing: pipe) {
      try SecureAppGroupFileSystem.createAndOpenPrivateDirectory(at: pipe)
    },
    "creating the state directory waited on the pipe"
  )
  #expect(throws: AppGroupFileSecurityError.invalidDirectoryType) { try created.get() }
}

// A subdirectory is opened with O_DIRECTORY, which refuses a pipe before any
// wait; this pins that it stays so.
@Test func aPipeInPlaceOfAStateSubdirectoryIsRefusedAtOnce() throws {
  let root = scratchDirectory("pipe-subdirectory")
  defer { removeEngineProtocolTestDirectory(root) }
  let directoryFD = try SecureAppGroupFileSystem.createAndOpenPrivateDirectory(at: root)
  defer { Darwin.close(directoryFD) }
  let pipe = root.appendingPathComponent("Working")
  try #require(mkfifo(pipe.path, 0o600) == 0)

  let outcome = try #require(
    outcomeWithoutWaiting(releasing: pipe) {
      try SecureAppGroupFileSystem.createAndOpenPrivateSubdirectory(
        in: directoryFD,
        named: "Working"
      )
    },
    "opening the state subdirectory waited on the pipe"
  )
  #expect(throws: AppGroupFileSecurityError.io(operation: "open-subdirectory", code: ENOTDIR)) {
    try outcome.get()
  }
}

@Test func aTunnelConfigurationReplacedByAPipeIsRefusedAtOnce() throws {
  let root = scratchDirectory("pipe-configuration")
  defer { removeEngineProtocolTestDirectory(root) }
  let store = AppGroupConfigurationStore(testingRootURL: root)
  let descriptor = try store.persist(
    Data(#"{"route":{"final":"direct"}}"#.utf8),
    slot: .tunnel,
    tunnelOptions: TunnelNetworkOptions(ipv6Enabled: true),
    credentialAudience: try testCredentialAudience(),
    installationID: try #require(UUID(uuidString: "11111111-1111-4111-8111-111111111111")),
    epoch: 1,
    generation: 1
  )
  let file = root.appendingPathComponent(descriptor.slot.fileName)
  try FileManager.default.removeItem(at: file)
  try #require(mkfifo(file.path, 0o600) == 0)

  let outcome = try #require(
    outcomeWithoutWaiting(releasing: file) { try store.load(descriptor) },
    "loading the tunnel configuration waited on the pipe"
  )
  #expect(throws: ConfigurationStoreError.unsafeMetadata(.invalidFileType)) {
    try outcome.get()
  }
}

@Test func anAcceptanceRecordReplacedByAPipeIsRefusedAtOnce() throws {
  let root = scratchDirectory("pipe-acceptance")
  defer { removeEngineProtocolTestDirectory(root) }
  let store = SandboxConfigurationAcceptanceStore(testingRootURL: root)
  try store.accept(try tunnelDescriptor(generation: 1))
  let record = root.appendingPathComponent("accepted.json")
  try FileManager.default.removeItem(at: record)
  try #require(mkfifo(record.path, 0o600) == 0)
  let next = try tunnelDescriptor(generation: 2)

  let outcome = try #require(
    outcomeWithoutWaiting(releasing: record) { try store.accept(next) },
    "accepting a configuration waited on the pipe"
  )
  #expect(throws: ConfigurationStoreError.unsafeMetadata(.invalidFileType)) {
    try outcome.get()
  }
}

@Test func stateDescriptorsBlockAsBefore() throws {
  let root = scratchDirectory("blocking")
  defer { removeEngineProtocolTestDirectory(root) }
  let directoryFD = try SecureAppGroupFileSystem.createAndOpenPrivateDirectory(at: root)
  defer { Darwin.close(directoryFD) }
  #expect(fcntl(directoryFD, F_GETFL) & O_NONBLOCK == 0)
  Darwin.close(
    try SecureAppGroupFileSystem.createPrivateRegularFile(
      in: directoryFD,
      named: "engine.json",
      flags: O_WRONLY
    )
  )

  let fileFD = try SecureAppGroupFileSystem.openPrivateRegularFile(
    in: directoryFD,
    named: "engine.json",
    flags: O_RDONLY
  )
  defer { Darwin.close(fileFD) }
  #expect(fcntl(fileFD, F_GETFL) & O_NONBLOCK == 0)
  let askedNotToBlock = try SecureAppGroupFileSystem.openPrivateRegularFile(
    in: directoryFD,
    named: "engine.json",
    flags: O_RDONLY | O_NONBLOCK
  )
  defer { Darwin.close(askedNotToBlock) }
  #expect(fcntl(askedNotToBlock, F_GETFL) & O_NONBLOCK != 0)
}
