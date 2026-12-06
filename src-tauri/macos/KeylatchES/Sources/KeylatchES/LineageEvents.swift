import EndpointSecurity
import Foundation
import KeylatchLineage

enum LineageEvents {
    /// The first message version that names a process's parent by audit token.
    private static let parentTokenVersion: UInt32 = 4

    static func key(_ token: audit_token_t) -> ProcessKey {
        ProcessKey(pid: Int32(bitPattern: token.val.5), pidVersion: token.val.7)
    }

    /// The event of an Endpoint Security message, or nil for one lineage does
    /// not follow.
    static func event(from message: UnsafePointer<es_message_t>) -> LineageEvent? {
        let m = message.pointee
        switch m.event_type {
        case ES_EVENT_TYPE_NOTIFY_FORK:
            // Endpoint Security never hands over a null process for these.
            let child = m.event.fork.child
            return .fork(parent: key(m.process.pointee.audit_token), child: key(child.pointee.audit_token))
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            let target = m.event.exec.target
            // The audit token of the new image carries a new pid version. A
            // spawn that no fork event preceded names its parent only here.
            let parent = m.version >= parentTokenVersion ? key(target.pointee.parent_audit_token) : nil
            return .exec(before: key(m.process.pointee.audit_token), after: key(target.pointee.audit_token), parent: parent)
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            return .exit(key(m.process.pointee.audit_token))
        default:
            return nil
        }
    }
}
