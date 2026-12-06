import Foundation

/// The question the extension answers over its Mach service, and the shape of
/// the answer. The broker speaks the same keys; it names both processes by pid
/// and pid version, the two fields of an audit token that identify one
/// incarnation.
public enum LineageProtocol {
    public static let version: Int64 = 1
    public static let versionKey = "version"
    public static let subjectPIDKey = "subject_pid"
    public static let subjectVersionKey = "subject_version"
    public static let rootPIDKey = "root_pid"
    public static let rootVersionKey = "root_version"
    public static let verdictKey = "verdict"

    /// A key from the wire values, or nil when a value cannot be a process.
    public static func key(pid: Int64, version: Int64) -> ProcessKey? {
        guard pid > 0, pid <= Int64(Int32.max), version >= 0, version <= Int64(UInt32.max) else { return nil }
        return ProcessKey(pid: Int32(pid), pidVersion: UInt32(version))
    }
}
