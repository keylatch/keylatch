import Foundation

/// Notices events the source did not deliver. Endpoint Security numbers the
/// messages it makes for a client, in one series for all events and one per
/// event type; a gap in either means messages were dropped.
public struct SequenceWatch {
    private var lastGlobal: UInt64?
    private var lastByKind: [Int: UInt64] = [:]

    public init() {}

    /// Records one message and returns how many were missed before it.
    public mutating func observe(kind: Int, seq: UInt64, global: UInt64) -> Int {
        var missed: UInt64 = 0
        if let last = lastGlobal, global > last + 1 {
            missed = global - last - 1
        }
        if let last = lastByKind[kind], seq > last + 1 {
            missed = max(missed, seq - last - 1)
        }
        lastGlobal = global
        lastByKind[kind] = seq
        return Int(min(missed, UInt64(Int32.max)))
    }
}
