import AppKit
import Foundation

typealias Record = [String: Any]
extension Dictionary where Key == String, Value == Any {
    func string(_ key: String) -> String { self[key] as? String ?? "" }
    func obj(_ key: String) -> Record { self[key] as? Record ?? [:] }
    func rows(_ key: String) -> [Record] { self[key] as? [Record] ?? [] }
    func flag(_ key: String) -> Bool { self[key] as? Bool == true }
    func number(_ key: String) -> Double? { (self[key] as? NSNumber)?.doubleValue }
    func label(_ key: String) -> String { string(key).shown }
}
extension String {
    var shown: String { isEmpty ? "—" : self }
}
struct DesktopError: LocalizedError {
    let detail: String
    var errorDescription: String? { detail }
    init(_ detail: String) { self.detail = detail }
}

private func schedule(_ run: (@convention(c) (UInt) -> Void)?, _ address: UInt) -> Bool {
    guard let run else { return false }
    DispatchQueue.main.async { run(address) }
    return true
}

private func receive(_ pointer: UnsafePointer<UInt8>?, _ length: Int) -> Bool {
    guard let pointer, length > 0 else { return false }
    let data = Data(bytes: pointer, count: length)
    DispatchQueue.main.async { Bridge.shared.receive(data) }
    return true
}

@MainActor
final class Bridge {
    static let shared = Bridge()
    var event: ((String, Any) -> Void)?
    var issue: ((String) -> Void)?
    private var next: UInt64 = 0
    @MainActor private final class Reply {
        let payload:Any
        init(_ value:Any){payload=value}
    }
    private var pending: [UInt64: (Result<Reply, Error>) -> Void] = [:]

    func start() throws {
        guard cfw_start(receiveNative, schedule) else { throw DesktopError("Unable to start Rust runtime") }
    }

    func receive(_ data: Data) {
        do {
            guard let json = try JSONSerialization.jsonObject(with: data) as? Record else {
                throw DesktopError("Invalid native response")
            }
            if let name = json["event"] as? String, let data = json["data"] {
                event?(name, data)
            } else if let id = json["id"] as? UInt64, let finish = pending.removeValue(forKey: id) {
                if let text = json["error"] as? String { finish(.failure(DesktopError(text))) }
                else if let value = json["data"] { finish(.success(Reply(value))) }
                else { finish(.failure(DesktopError("Incomplete native response"))) }
            } else { throw DesktopError("Unrecognized response ID") }
        } catch { issue?(error.localizedDescription) }
    }

    func invoke(_ command: String, _ args: Record = [:]) async throws -> Any {
        let bytes = try JSONSerialization.data(withJSONObject: ["command": command, "args": args])
        next += 1
        let id = next
        let reply: Reply = try await withCheckedThrowingContinuation { continuation in
            pending[id] = { continuation.resume(with: $0) }
            let accepted = bytes.withUnsafeBytes { cfw_call(id, $0.bindMemory(to: UInt8.self).baseAddress, bytes.count) }
            if !accepted {
                pending.removeValue(forKey: id)
                continuation.resume(throwing: DesktopError("Request not accepted · " + command))
            }
        }
        return reply.payload
    }

    func object(_ command: String, _ args: Record = [:]) async throws -> Record {
        guard let value = try await invoke(command, args) as? Record else {
            throw DesktopError("Unexpected response · " + command)
        }
        return value
    }
}
private let receiveNative: @convention(c) (UnsafePointer<UInt8>?, Int) -> Bool = receive
