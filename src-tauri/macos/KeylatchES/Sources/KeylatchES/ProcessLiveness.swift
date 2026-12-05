import Darwin
import KeylatchLineage

enum ProcessLiveness {
    /// libproc's unique identifier record, which the SDK headers leave out: 56
    /// bytes, with the pid version as the int32 at offset 32.
    private static let flavor: Int32 = 17
    private static let recordSize = 56
    private static let versionOffset = 32

    /// Whether the process a key names is still running as that incarnation.
    static func isAlive(_ key: ProcessKey) -> Bool {
        var record = [UInt8](repeating: 0, count: recordSize)
        let n = proc_pidinfo(key.pid, flavor, 0, &record, Int32(recordSize))
        guard n == Int32(recordSize) else { return false }
        let version = record.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: versionOffset, as: UInt32.self) }
        return version == key.pidVersion
    }
}
