import Foundation

/// Lets at most one sweep be queued or running, and starts them at least
/// `minimumInterval` apart, so a flood of requests for a sweep makes one.
public final class SweepGate {
    private let lock = NSLock()
    private let minimumInterval: TimeInterval
    private var busy = false
    private var lastEnd: TimeInterval?

    public init(minimumInterval: TimeInterval = 1) {
        self.minimumInterval = minimumInterval
    }

    /// Returns true when the caller may start a sweep now; it must then call
    /// `finish`.
    public func begin(now: TimeInterval) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if busy { return false }
        if let last = lastEnd, now - last < minimumInterval { return false }
        busy = true
        return true
    }

    public func finish(now: TimeInterval) {
        lock.lock()
        busy = false
        lastEnd = now
        lock.unlock()
    }
}
