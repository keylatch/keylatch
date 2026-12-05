import Foundation
import KeylatchLineage
import os
import Security
import XPC

/// The Mach service the broker asks. Every connection must satisfy the code
/// requirement before a message of it is delivered: the system checks the
/// peer's audit token against the requirement and invalidates the connection
/// when it does not match, so a process that is not the broker is never
/// answered.
final class LineageService {
    private let name: String
    private let requirement: String
    private let table: LineageTable
    private let brokerAccount: String
    private var unknownAnswers = 0
    private let queue = DispatchQueue(label: "dev.keylatch.endpointsecurity.xpc")
    private let log = Logger(subsystem: "com.keylatch.app.endpointsecurity", category: "xpc")

    /// Nil when the requirement does not parse, so a bad stamp refuses to
    /// serve instead of serving everyone.
    init?(name: String, requirement: String, brokerAccount: String, table: LineageTable) {
        var parsed: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, SecCSFlags(), &parsed) == errSecSuccess, parsed != nil else {
            return nil
        }
        self.name = name
        self.requirement = requirement
        self.brokerAccount = brokerAccount
        self.table = table
    }

    func start() {
        let listener = xpc_connection_create_mach_service(name, queue, UInt64(XPC_CONNECTION_MACH_SERVICE_LISTENER))
        xpc_connection_set_event_handler(listener) { [self] peer in
            guard xpc_get_type(peer) == XPC_TYPE_CONNECTION else { return }
            accept(peer)
        }
        xpc_connection_resume(listener)
    }

    private func accept(_ peer: xpc_connection_t) {
        // Set before the connection is resumed; the system refuses a message
        // of a peer that does not satisfy it.
        guard xpc_connection_set_peer_code_signing_requirement(peer, requirement) == 0 else {
            log.error("a connection could not be bound to the broker requirement; it was dropped")
            xpc_connection_cancel(peer)
            return
        }
        // The requirement says which program; this says which account runs it.
        // The signed broker also runs for the person who installed it when they
        // start it by hand, and that run must not be answered.
        guard let broker = getpwnam(brokerAccount), xpc_connection_get_euid(peer) == broker.pointee.pw_uid else {
            log.error("a connection was dropped: it does not run as the broker's account")
            xpc_connection_cancel(peer)
            return
        }
        xpc_connection_set_target_queue(peer, queue)
        xpc_connection_set_event_handler(peer) { [self] message in
            guard xpc_get_type(message) == XPC_TYPE_DICTIONARY else { return }
            answer(message, on: peer)
        }
        xpc_connection_resume(peer)
    }

    private func answer(_ message: xpc_object_t, on peer: xpc_connection_t) {
        guard let reply = xpc_dictionary_create_reply(message) else { return }
        let answer = verdict(of: message)
        if answer == .unknown {
            // Processes that began before the extension did are unknown to it;
            // the broker reads the process table for those.
            unknownAnswers += 1
            log.debug("answered unknown (\(self.unknownAnswers, privacy: .public) so far)")
        }
        xpc_dictionary_set_int64(reply, LineageProtocol.verdictKey, answer.rawValue)
        xpc_connection_send_message(peer, reply)
    }

    private func verdict(of message: xpc_object_t) -> Verdict {
        guard xpc_dictionary_get_int64(message, LineageProtocol.versionKey) == LineageProtocol.version,
              let subject = LineageProtocol.key(
                  pid: xpc_dictionary_get_int64(message, LineageProtocol.subjectPIDKey),
                  version: xpc_dictionary_get_int64(message, LineageProtocol.subjectVersionKey)),
              let root = LineageProtocol.key(
                  pid: xpc_dictionary_get_int64(message, LineageProtocol.rootPIDKey),
                  version: xpc_dictionary_get_int64(message, LineageProtocol.rootVersionKey))
        else { return .unknown }
        return table.verdict(subject: subject, root: root)
    }
}
