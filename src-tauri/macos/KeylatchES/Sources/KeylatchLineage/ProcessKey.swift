import Foundation

/// One incarnation of a process: its pid and the pid version of its audit
/// token. The kernel bumps the version when it reuses a pid and when a process
/// executes a new image, so two keys with the same pid never name the same
/// process by accident.
public struct ProcessKey: Hashable, Sendable {
    public let pid: Int32
    public let pidVersion: UInt32

    public init(pid: Int32, pidVersion: UInt32) {
        self.pid = pid
        self.pidVersion = pidVersion
    }
}

/// An event of the process table, reduced to what lineage needs.
public enum LineageEvent: Equatable, Sendable {
    /// `parent` forked `child`.
    case fork(parent: ProcessKey, child: ProcessKey)
    /// `before` replaced its image and is now `after`. `parent` is the parent
    /// of the new image when the source names it; a spawn that was not
    /// preceded by a fork event reaches the table only through this event.
    case exec(before: ProcessKey, after: ProcessKey, parent: ProcessKey?)
    /// The process ended.
    case exit(ProcessKey)
}

/// The answer to "is this process a descendant of that one?".
public enum Verdict: Int64, Sendable {
    /// The table cannot tell: one side is not known, or the chain above the
    /// subject starts before the table did.
    case unknown = -1
    case no = 0
    case yes = 1
}
