// Creates the ML-DSA-65 (FIPS 204) key that co-signs Clash for Mac updates.
//
// Run it once, on the release Mac, in your own login session:
//
//     xcrun swift scripts/updater_ml_dsa_keygen.swift
//
// The 32-byte key seed goes straight into the login Keychain as service
// com.bill.clashformac.release.updater, account updater-mldsa65-v1, stored as
// 64 lowercase hexadecimal characters. The seed is never printed or written to
// a file, and it reaches /usr/bin/security through a pipe, never through a
// command line. The item trusts no application: every reader, /usr/bin/security
// included, needs your approval at a prompt. An existing item is never
// replaced. The script prints only the public key, which belongs in
// plugins.updater.mlDsa65Pubkey of apps/cfw-tauri-shell/tauri.conf.json.
import CryptoKit
import Darwin
import Foundation

// Where this tool finds the machine. The home directory comes from the password
// database, never from HOME. The tests replace exactly these two lines.
let securityTool = "/usr/bin/security"
let userHome = getpwuid(getuid()).flatMap { $0.pointee.pw_dir }.map { String(cString: $0) }

let service = "com.bill.clashformac.release.updater"
let account = "updater-mldsa65-v1"
let label = "Clash for Mac updater ML-DSA-65 key"
// errSecItemNotFound, as /usr/bin/security reports it in its exit status.
let itemNotFoundStatus: Int32 = 44

struct KeygenFailure: Error {
  let message: String
}

struct ToolResult {
  let status: Int32
  let output: String
  let errors: String
}

func homeDirectory() throws -> String {
  guard let userHome else {
    throw KeygenFailure(message: "the home directory of this user is unknown")
  }
  return userHome
}

func loginKeychain(home: String) throws -> String {
  let path = home + "/Library/Keychains/login.keychain-db"
  var metadata = stat()
  guard lstat(path, &metadata) == 0, metadata.st_mode & S_IFMT == S_IFREG else {
    throw KeygenFailure(message: "the login Keychain is not a regular file at \(path)")
  }
  // The path is quoted inside a security(1) interactive command line.
  guard !path.unicodeScalars.contains(where: { $0 == "\"" || $0 == "\\" || $0.value < 0x20 })
  else {
    throw KeygenFailure(message: "the login Keychain path cannot be quoted safely")
  }
  return path
}

func runSecurity(_ arguments: [String], input: String?, home: String) throws -> ToolResult {
  let process = Process()
  process.executableURL = URL(fileURLWithPath: securityTool)
  process.arguments = arguments
  process.environment = [
    "HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C",
  ]
  let output = Pipe()
  let errors = Pipe()
  process.standardOutput = output
  process.standardError = errors
  let standardInput = Pipe()
  process.standardInput = input == nil ? FileHandle.nullDevice : standardInput
  try process.run()
  if let input {
    try standardInput.fileHandleForWriting.write(contentsOf: Data(input.utf8))
    try standardInput.fileHandleForWriting.close()
  }
  // The tool's answers are a few hundred bytes, well within one pipe buffer.
  process.waitUntilExit()
  return ToolResult(
    status: process.terminationStatus,
    output: String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self),
    errors: String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
}

/// Looks the item up by its attributes only; this never reads the secret and
/// never prompts.
func lookUpItem(keychain: String, home: String) throws -> ToolResult {
  try runSecurity(
    ["find-generic-password", "-s", service, "-a", account, keychain], input: nil, home: home)
}

func requireStoredItem(_ result: ToolResult, keychain: String) throws {
  let attributes = result.output
  func count(_ needle: String) -> Int { attributes.components(separatedBy: needle).count - 1 }
  guard result.status == 0,
    count("keychain: \"\(keychain)\"") == 1,
    count("class: \"genp\"") == 1,
    count("\"acct\"<blob>=\"\(account)\"") == 1,
    count("\"svce\"<blob>=\"\(service)\"") == 1,
    !attributes.contains("\"sync\"")
  else {
    throw KeygenFailure(
      message: """
        the new item could not be confirmed in \(keychain); open Keychain Access, \
        look for \(service) / \(account) in every keychain, and delete it before running \
        this again
        """)
  }
}

func hex(_ bytes: some Sequence<UInt8>) -> String {
  bytes.map { String(format: "%02x", $0) }.joined()
}

func createKey() throws {
  guard CommandLine.arguments.count == 1 else {
    throw KeygenFailure(message: "usage: xcrun swift scripts/updater_ml_dsa_keygen.swift")
  }
  guard getuid() != 0 else {
    throw KeygenFailure(message: "run this as yourself, not as root")
  }
  let home = try homeDirectory()
  let keychain = try loginKeychain(home: home)
  let existing = try lookUpItem(keychain: keychain, home: home)
  if existing.status == 0 {
    throw KeygenFailure(
      message: """
        \(service) / \(account) already exists in the login Keychain; it was left alone
        """)
  }
  guard existing.status == itemNotFoundStatus else {
    throw KeygenFailure(message: "the Keychain lookup failed: \(existing.errors)")
  }

  let key = try MLDSA65.PrivateKey()
  let seed = key.seedRepresentation
  let publicKey = key.publicKey.rawRepresentation
  let rederived = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: key.publicKey)
  guard seed.count == 32, publicKey.count == 1952,
    rederived.publicKey.rawRepresentation == publicKey
  else {
    throw KeygenFailure(message: "CryptoKit returned an unexpected ML-DSA-65 key")
  }

  // -T "" removes the creating tool's silent access, and without -U an
  // existing item is refused rather than replaced.
  let command = """
    add-generic-password -s "\(service)" -a "\(account)" -l "\(label)" -T "" \
    -w "\(hex(seed))" "\(keychain)"

    """
  let stored = try runSecurity(["-i"], input: command, home: home)
  guard stored.status == 0 else {
    throw KeygenFailure(message: "the Keychain refused the new item: \(stored.errors)")
  }
  try requireStoredItem(try lookUpItem(keychain: keychain, home: home), keychain: keychain)

  print("Created \(service) / \(account) in \(keychain).")
  print("Public key for plugins.updater.mlDsa65Pubkey:")
  print(publicKey.base64EncodedString())
  print("SHA-256 of the public key: \(hex(SHA256.hash(data: publicKey)))")
}

do {
  try createKey()
} catch let failure as KeygenFailure {
  FileHandle.standardError.write(Data("error: \(failure.message)\n".utf8))
  exit(1)
} catch {
  FileHandle.standardError.write(Data("error: \(error)\n".utf8))
  exit(1)
}
