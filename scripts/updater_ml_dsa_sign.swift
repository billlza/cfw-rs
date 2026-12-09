// Adds the ML-DSA-65 (FIPS 204) signature to a Clash for Mac update signature.
//
//     xcrun swift scripts/updater_ml_dsa_sign.swift <tauri.conf.json> <archive>
//
// <archive>.sig is the minisign signature file the Tauri signer made for
// <archive>: base64 of four text lines. Minisign does not authenticate the
// first of them, the untrusted comment, and releases up to 0.5.1 ignore it.
// This tool replaces that line with
//
//     untrusted comment: cfw-rs ml-dsa-65 v1 <base64 signature>
//
// and leaves the other three lines byte for byte as they were. The signature
// covers the statement "file=<archive name>\nsha512=<hex digest>\n" under the
// context "cfw-rs update archive v1". The application
// (apps/cfw-tauri-shell/src/updater/download/ml_dsa.rs) and the release
// verifier (crates/cfw-release-verifier) check exactly that with another
// implementation; keep the three identical.
//
// The key seed is read from the login Keychain item that
// scripts/updater_ml_dsa_keygen.swift created. The item trusts no application,
// so macOS asks for approval at every read. The seed is never printed, written
// to a file or passed on a command line. Signing fails unless the seed derives
// the public key in plugins.updater.mlDsa65Pubkey of <tauri.conf.json>, and the
// file is replaced only after that key verified the new signature.
//
// The tool prints nothing when it succeeds.
import CryptoKit
import Darwin
import Foundation

// Where this tool finds the machine. The home directory comes from the password
// database, never from HOME. The tests replace exactly these two lines.
let securityTool = "/usr/bin/security"
let userHome = getpwuid(getuid()).flatMap { $0.pointee.pw_dir }.map { String(cString: $0) }

let service = "com.bill.clashformac.release.updater"
let account = "updater-mldsa65-v1"
let context = Data("cfw-rs update archive v1".utf8)
let commentPrefix = "untrusted comment: cfw-rs ml-dsa-65 v1 "
let maximumConfigurationBytes = 1024 * 1024
let maximumSignatureFileBytes = 16 * 1024
let maximumArchiveNameBytes = 255

struct SigningFailure: Error {
  let message: String
}

struct ToolResult {
  let status: Int32
  let output: Data
}

func homeDirectory() throws -> String {
  guard let userHome else {
    throw SigningFailure(message: "the home directory of this user is unknown")
  }
  return userHome
}

/// Runs /usr/bin/security with no input and a fixed environment.
func runSecurity(_ arguments: [String], home: String) throws -> ToolResult {
  let process = Process()
  process.executableURL = URL(fileURLWithPath: securityTool)
  process.arguments = arguments
  process.environment = [
    "HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C",
  ]
  let output = Pipe()
  process.standardInput = FileHandle.nullDevice
  process.standardOutput = output
  process.standardError = FileHandle.nullDevice
  try process.run()
  let captured = output.fileHandleForReading.readDataToEndOfFile()
  process.waitUntilExit()
  return ToolResult(status: process.terminationStatus, output: captured)
}

/// A regular file that is not a symbolic link, no larger than `maximum`.
func readBoundedFile(_ path: String, maximum: Int, label: String) throws -> Data {
  var status = stat()
  guard lstat(path, &status) == 0, status.st_mode & S_IFMT == S_IFREG else {
    throw SigningFailure(message: "\(label) is not a regular file: \(path)")
  }
  guard status.st_size > 0, status.st_size <= maximum else {
    throw SigningFailure(message: "\(label) size is outside 1...\(maximum) bytes: \(path)")
  }
  guard let data = FileManager.default.contents(atPath: path), data.count == status.st_size
  else {
    throw SigningFailure(message: "\(label) cannot be read: \(path)")
  }
  return data
}

/// The release's ML-DSA-65 public key from the Tauri configuration.
func embeddedPublicKey(configuration: String) throws -> MLDSA65.PublicKey {
  let data = try readBoundedFile(
    configuration, maximum: maximumConfigurationBytes, label: "the Tauri configuration")
  guard
    let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
    let plugins = root["plugins"] as? [String: Any],
    let updater = plugins["updater"] as? [String: Any],
    let encoded = updater["mlDsa65Pubkey"] as? String,
    let raw = Data(base64Encoded: encoded),
    let key = try? MLDSA65.PublicKey(rawRepresentation: raw)
  else {
    throw SigningFailure(
      message: "plugins.updater.mlDsa65Pubkey is missing or not an ML-DSA-65 public key")
  }
  return key
}

/// An archive name as the application and the release verifier accept it.
func isSafeArchiveName(_ name: String) -> Bool {
  let bytes = Array(name.utf8)
  return !bytes.isEmpty && bytes.count <= maximumArchiveNameBytes && name != "." && name != ".."
    && !bytes.contains { $0 < 0x20 || $0 == 0x7f || $0 == 0x2f || $0 == 0x5c || $0 == 0x3a }
}

/// The lines of the minisign signature file after its untrusted comment,
/// provided it is the Tauri signer's signature of an archive of this name
/// and carries no ML-DSA-65 signature yet.
func minisignLines(signatureFile: Data, archiveName: String) throws -> Substring {
  guard
    let text = String(data: signatureFile, encoding: .utf8),
    let decoded = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines)),
    let envelope = String(data: decoded, encoding: .utf8),
    let firstBreak = envelope.firstIndex(of: "\n")
  else {
    throw SigningFailure(message: "the signature file is not a base64 minisign signature")
  }
  let comment = envelope[..<firstBreak]
  let signed = envelope[envelope.index(after: firstBreak)...]
  var lines = signed.split(separator: "\n", omittingEmptySubsequences: false)
  if lines.last == "" {
    lines.removeLast()
  }
  guard comment.hasPrefix("untrusted comment: "), lines.count == 3, !lines.contains("") else {
    throw SigningFailure(message: "the signature file is not a four-line minisign signature")
  }
  guard !comment.hasPrefix(commentPrefix) else {
    throw SigningFailure(message: "the signature file already carries an ML-DSA-65 signature")
  }
  let fields = lines[1].split(separator: "\t", omittingEmptySubsequences: false)
  guard
    fields.count == 2, fields[0].hasPrefix("trusted comment: timestamp:"),
    fields[1] == "file:\(archiveName)"
  else {
    throw SigningFailure(message: "the minisign signature does not name this archive")
  }
  return signed
}

/// The lowercase hexadecimal SHA-512 of a regular file, read in pieces.
func sha512Hex(of path: String) throws -> String {
  var status = stat()
  guard lstat(path, &status) == 0, status.st_mode & S_IFMT == S_IFREG, status.st_size > 0 else {
    throw SigningFailure(message: "the archive is not a non-empty regular file: \(path)")
  }
  guard let handle = FileHandle(forReadingAtPath: path) else {
    throw SigningFailure(message: "the archive cannot be opened: \(path)")
  }
  defer { try? handle.close() }
  var digest = SHA512()
  var total: Int64 = 0
  while let piece = try handle.read(upToCount: 1024 * 1024), !piece.isEmpty {
    digest.update(data: piece)
    total += Int64(piece.count)
  }
  guard total == status.st_size else {
    throw SigningFailure(message: "the archive changed while it was read: \(path)")
  }
  return digest.finalize().map { String(format: "%02x", $0) }.joined()
}

/// Reads the key seed from the one login Keychain item. macOS asks the user
/// to approve the read.
func readSeed(home: String) throws -> Data {
  let keychain = home + "/Library/Keychains/login.keychain-db"
  var status = stat()
  guard lstat(keychain, &status) == 0, status.st_mode & S_IFMT == S_IFREG else {
    throw SigningFailure(message: "the login Keychain is not a regular file at \(keychain)")
  }
  let query = ["find-generic-password", "-s", service, "-a", account]
  let item = try runSecurity(query + [keychain], home: home)
  let metadata = String(data: item.output, encoding: .utf8) ?? ""
  func count(_ needle: String) -> Int { metadata.components(separatedBy: needle).count - 1 }
  guard
    item.status == 0, count("keychain: \"\(keychain)\"") == 1, count("class: \"genp\"") == 1,
    count("\"acct\"<blob>=\"\(account)\"") == 1, count("\"svce\"<blob>=\"\(service)\"") == 1,
    !metadata.contains("\"sync\"")
  else {
    throw SigningFailure(
      message: "the Keychain item \(service) / \(account) is missing, duplicated or synchronized")
  }
  let secret = try runSecurity(query + ["-w", keychain], home: home)
  guard secret.status == 0 else {
    throw SigningFailure(message: "the Keychain did not release the key seed")
  }
  var text = Array(secret.output)
  defer { text.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
  if text.last == 0x0a {
    text.removeLast()
  }
  guard text.count == 64 else {
    throw SigningFailure(message: "the Keychain item does not hold a 32-byte seed")
  }
  var seed = Data(capacity: 32)
  for index in stride(from: 0, to: 64, by: 2) {
    guard
      let high = Character(UnicodeScalar(text[index])).hexDigitValue,
      let low = Character(UnicodeScalar(text[index + 1])).hexDigitValue,
      !Character(UnicodeScalar(text[index])).isUppercase,
      !Character(UnicodeScalar(text[index + 1])).isUppercase
    else {
      throw SigningFailure(message: "the Keychain item does not hold a 32-byte seed")
    }
    seed.append(UInt8(high * 16 + low))
  }
  return seed
}

/// Replaces `path` with `contents` through a private file beside it.
func replaceFile(_ path: String, with contents: Data) throws {
  let temporary = path + ".ml-dsa.tmp"
  let descriptor = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
  guard descriptor >= 0 else {
    throw SigningFailure(message: "the new signature file cannot be created beside \(path)")
  }
  var published = false
  defer {
    close(descriptor)
    if !published {
      unlink(temporary)
    }
  }
  let written = contents.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
  guard written == contents.count, fsync(descriptor) == 0, rename(temporary, path) == 0 else {
    throw SigningFailure(message: "the new signature file cannot be written to \(path)")
  }
  published = true
}

func sign() throws {
  guard CommandLine.arguments.count == 3 else {
    throw SigningFailure(
      message: "usage: updater_ml_dsa_sign.swift <tauri.conf.json> <archive>")
  }
  guard getuid() != 0 else {
    throw SigningFailure(message: "run this as the release user, not as root")
  }
  let configurationPath = CommandLine.arguments[1]
  let archivePath = CommandLine.arguments[2]
  let signaturePath = archivePath + ".sig"
  let archiveName = URL(fileURLWithPath: archivePath).lastPathComponent
  guard isSafeArchiveName(archiveName) else {
    throw SigningFailure(message: "the archive name is not a safe file name")
  }

  let publicKey = try embeddedPublicKey(configuration: configurationPath)
  let signatureFile = try readBoundedFile(
    signaturePath, maximum: maximumSignatureFileBytes, label: "the signature file")
  let signed = try minisignLines(signatureFile: signatureFile, archiveName: archiveName)
  let statement = Data("file=\(archiveName)\nsha512=\(try sha512Hex(of: archivePath))\n".utf8)

  var seed = try readSeed(home: try homeDirectory())
  defer { seed.resetBytes(in: 0..<seed.count) }
  guard let key = try? MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: publicKey) else {
    throw SigningFailure(
      message: "the Keychain key is not the key in plugins.updater.mlDsa65Pubkey")
  }
  let signature = try key.signature(for: statement, context: context)
  guard signature.count == 3309,
    publicKey.isValidSignature(signature, for: statement, context: context)
  else {
    throw SigningFailure(message: "the new signature does not verify")
  }

  let envelope = commentPrefix + signature.base64EncodedString() + "\n" + signed
  let contents = Data(Data(envelope.utf8).base64EncodedString().utf8)
  guard contents.count <= maximumSignatureFileBytes else {
    throw SigningFailure(message: "the new signature file exceeds its size limit")
  }
  // The same file must still be there: nothing replaced it while the user was asked.
  guard
    try readBoundedFile(
      signaturePath, maximum: maximumSignatureFileBytes, label: "the signature file")
      == signatureFile
  else {
    throw SigningFailure(message: "the signature file changed while it was signed")
  }
  try replaceFile(signaturePath, with: contents)
}

do {
  try sign()
} catch let failure as SigningFailure {
  FileHandle.standardError.write(Data("error: \(failure.message)\n".utf8))
  exit(1)
} catch {
  FileHandle.standardError.write(Data("error: \(error)\n".utf8))
  exit(1)
}
