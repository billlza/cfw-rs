import Darwin
import Foundation
import Testing

@testable import CFWAppleNetwork

// Before taking over from the earlier app's background services, the observer
// reads files of that app. Opening a named pipe for reading waits until
// another program opens it for writing, so a pipe in the place of one of them
// held that check; it is refused at once, and a regular file is still read
// whole.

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
/// fails instead of hanging the run. (CFWSharedProtocolTests has the same
/// helper; test targets cannot share code.)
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

private func installed40019ScratchDirectory() throws -> URL {
  let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
    "cfw-40019-read-\(UUID().uuidString)", isDirectory: true)
  try FileManager.default.createDirectory(
    at: directory, withIntermediateDirectories: false,
    attributes: [.posixPermissions: 0o700])
  return directory
}

private func removeInstalled40019ScratchDirectory(_ directory: URL) {
  do {
    try FileManager.default.removeItem(at: directory)
  } catch {
    Issue.record("Failed to remove the 40019 read test directory: \(error)")
  }
}

@Test func installed40019FileReadTakesARegularFileWhole() throws {
  let directory = try installed40019ScratchDirectory()
  defer { removeInstalled40019ScratchDirectory(directory) }
  let file = directory.appendingPathComponent("Info.plist")
  let contents = Data(#"<plist version="1.0"><dict/></plist>"#.utf8)
  try contents.write(to: file)

  let read = try Installed40019ServiceProcessObserver().readRegularFile(
    file.path, maximumBytes: 1 << 20, expectedUID: geteuid())
  #expect(read == contents)
}

@Test func installed40019FileReadRefusesAPipeAtOnce() throws {
  let directory = try installed40019ScratchDirectory()
  defer { removeInstalled40019ScratchDirectory(directory) }
  let pipe = directory.appendingPathComponent("Info.plist")
  try #require(mkfifo(pipe.path, 0o600) == 0)

  let outcome = try #require(
    outcomeWithoutWaiting(releasing: pipe) {
      try Installed40019ServiceProcessObserver().readRegularFile(
        pipe.path, maximumBytes: 1 << 20, expectedUID: geteuid())
    },
    "reading the earlier app's file waited on the pipe"
  )
  // The observer has one error, which refuses whatever it cannot trust.
  #expect(throws: (any Error).self) { try outcome.get() }
}
