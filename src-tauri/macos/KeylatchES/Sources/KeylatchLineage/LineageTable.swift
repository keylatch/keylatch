import Foundation

/// The fork tree of the running system, keyed by process incarnation.
///
/// A process keeps the parent it was forked from for as long as the table
/// holds it. A parent that exits does not rewrite its children: a child that
/// the kernel reparents to launchd stays below the process that started it, and
/// that is what makes a double fork visible. An exited process stays in the
/// table, marked dead, only while a process below it is still recorded; the
/// last descendant to go removes the chain.
public final class LineageTable {
    /// The most processes the table holds. Past it new processes are not
    /// recorded and answer `unknown`, so a fork flood cannot grow the table
    /// without bound.
    public static let defaultCapacity = 262_144
    /// The longest chain a query follows.
    public static let maxDepth = 4096

    private struct Node {
        var parent: Int?
        var keys: Set<ProcessKey>
        var alive = true
        /// Whether the table saw this process begin, so the chain above it is
        /// whole. A process that was already running when the table started
        /// has an unseen past.
        var seen: Bool
        var children = 0
    }

    private let lock = NSLock()
    private let capacity: Int
    private var nodes: [Int: Node] = [:]
    private var ids: [ProcessKey: Int] = [:]
    private var nextID = 1
    private var rejected = 0

    public init(capacity: Int = LineageTable.defaultCapacity) {
        self.capacity = capacity
    }

    /// The number of processes held, live or kept for a live descendant.
    public var count: Int { locked { nodes.count } }

    /// The number of processes left unrecorded because the table was full.
    public var droppedCount: Int { locked { rejected } }

    public func apply(_ event: LineageEvent) {
        locked {
            switch event {
            case let .fork(parent, child): fork(parent: parent, child: child)
            case let .exec(before, after, parent): exec(before: before, after: after, parent: parent)
            case let .exit(key): exit(key)
            }
        }
    }

    public func apply(_ events: [LineageEvent]) {
        for event in events { apply(event) }
    }

    /// Whether `subject` is a descendant of `root`, below it at any depth. A
    /// process is not its own descendant.
    public func verdict(subject: ProcessKey, root: ProcessKey) -> Verdict {
        locked {
            guard let rootID = ids[root], var cur = ids[subject] else { return .unknown }
            if cur == rootID { return .no }
            for _ in 0..<Self.maxDepth {
                guard let node = nodes[cur] else { return .unknown }
                guard let parent = node.parent else { return node.seen ? .no : .unknown }
                if parent == rootID { return .yes }
                cur = parent
            }
            return .unknown
        }
    }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    private func fork(parent: ProcessKey, child: ProcessKey) {
        forget(child)
        guard let parentID = ensure(parent) else { return }
        _ = create(child, parent: parentID, seen: true)
    }

    private func exec(before: ProcessKey, after: ProcessKey, parent: ProcessKey?) {
        if after == before { return }
        if let id = ids[before] {
            // The same process under a new image: both keys name it, so a root
            // registered under the old key still matches.
            if ids[after] == nil {
                ids[after] = id
                nodes[id]?.keys.insert(after)
            }
            return
        }
        forget(after)
        let parentID = parent.flatMap { ensure($0) }
        _ = create(after, parent: parentID, seen: parentID != nil)
    }

    private func exit(_ key: ProcessKey) {
        guard let id = ids[key] else { return }
        nodes[id]?.alive = false
        prune(id)
    }

    /// The id of a process, recorded as an unseen one when it is new. launchd
    /// and the kernel have no parent to be unseen from.
    private func ensure(_ key: ProcessKey) -> Int? {
        if let id = ids[key] { return id }
        return create(key, parent: nil, seen: key.pid <= 1)
    }

    private func create(_ key: ProcessKey, parent: Int?, seen: Bool) -> Int? {
        guard nodes.count < capacity else {
            rejected += 1
            return nil
        }
        let id = nextID
        nextID += 1
        nodes[id] = Node(parent: parent, keys: [key], seen: seen)
        ids[key] = id
        if let parent { nodes[parent]?.children += 1 }
        return id
    }

    /// Drops a key the table still holds for a process that is gone, because
    /// its exit was missed.
    private func forget(_ key: ProcessKey) {
        guard let id = ids.removeValue(forKey: key) else { return }
        nodes[id]?.keys.remove(key)
        if nodes[id]?.keys.isEmpty == true {
            nodes[id]?.alive = false
            prune(id)
        }
    }

    /// Removes a dead process with no process below it, then the dead
    /// processes above that only it kept.
    private func prune(_ start: Int) {
        var cur: Int? = start
        while let id = cur, let node = nodes[id], !node.alive, node.children == 0 {
            for key in node.keys { ids[key] = nil }
            nodes[id] = nil
            if let parent = node.parent { nodes[parent]?.children -= 1 }
            cur = node.parent
        }
    }
}
