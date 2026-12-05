import XCTest
@testable import KeylatchLineage

private func key(_ pid: Int32, _ version: UInt32 = 1) -> ProcessKey {
    ProcessKey(pid: pid, pidVersion: version)
}

private let launchd = key(1, 1)

/// A table that has seen `events` since boot.
private func replay(_ events: [LineageEvent]) -> LineageTable {
    let table = LineageTable()
    table.apply(events)
    return table
}

final class LineageTableTests: XCTestCase {
    func testChildAndGrandchildDescendFromTheRoot() {
        let root = key(100)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: key(101)),
            .fork(parent: key(101), child: key(102)),
        ])
        XCTAssertEqual(table.verdict(subject: key(101), root: root), .yes)
        XCTAssertEqual(table.verdict(subject: key(102), root: root), .yes)
    }

    func testAProcessIsNotItsOwnDescendant() {
        let root = key(100)
        let table = replay([.fork(parent: launchd, child: root)])
        XCTAssertEqual(table.verdict(subject: root, root: root), .no)
    }

    func testDoubleForkReparentedToLaunchdStaysBelowTheRoot() {
        // root forks a helper, the helper forks the worker and exits at once.
        // The kernel reparents the worker to launchd; no event says so.
        let root = key(100)
        let helper = key(101)
        let worker = key(102)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: helper),
            .fork(parent: helper, child: worker),
            .exec(before: worker, after: key(102, 2), parent: nil),
            .exit(helper),
        ])
        XCTAssertEqual(table.verdict(subject: key(102, 2), root: root), .yes)
        XCTAssertEqual(table.verdict(subject: worker, root: root), .yes)
    }

    func testReparentToLaunchdThroughALaterForkOfLaunchdIsNotTheRoots() {
        let root = key(100)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: launchd, child: key(300)),
            .fork(parent: key(300), child: key(301)),
        ])
        XCTAssertEqual(table.verdict(subject: key(301), root: root), .no)
        XCTAssertEqual(table.verdict(subject: key(300), root: root), .no)
    }

    func testDescendantOutlivesItsExitedRoot() {
        let root = key(100)
        let child = key(101)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: child),
            .exit(root),
        ])
        XCTAssertEqual(table.verdict(subject: child, root: root), .yes)
    }

    func testPidReuseWithANewPidVersionIsADifferentProcess() {
        let root = key(100, 1)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: key(101, 1)),
            .exit(key(101, 1)),
            .exit(root),
            // The kernel hands pid 100 and 101 out again, with new versions.
            .fork(parent: launchd, child: key(100, 2)),
            .fork(parent: key(100, 2), child: key(101, 2)),
        ])
        XCTAssertEqual(table.verdict(subject: key(101, 2), root: key(100, 2)), .yes)
        // The old root is gone, so nothing can be said to descend from it.
        XCTAssertEqual(table.verdict(subject: key(101, 2), root: root), .unknown)
        XCTAssertEqual(table.verdict(subject: key(101, 1), root: root), .unknown)
    }

    func testPidReuseUnderALiveTombstoneDoesNotInheritTheOldLineage() {
        let root = key(100, 1)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: key(101, 1)),
            .fork(parent: key(101, 1), child: key(102, 1)),
            .exit(key(101, 1)),
            // pid 101 is reused while its dead earlier incarnation is kept for
            // the live process below it.
            .fork(parent: launchd, child: key(101, 2)),
        ])
        XCTAssertEqual(table.verdict(subject: key(102, 1), root: root), .yes)
        XCTAssertEqual(table.verdict(subject: key(101, 2), root: root), .no)
    }

    func testExecWithinADescendantKeepsItBelowTheRoot() {
        let root = key(100)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: key(101, 1)),
            .exec(before: key(101, 1), after: key(101, 2), parent: root),
            .fork(parent: key(101, 2), child: key(102)),
        ])
        XCTAssertEqual(table.verdict(subject: key(101, 2), root: root), .yes)
        XCTAssertEqual(table.verdict(subject: key(101, 1), root: root), .yes)
        XCTAssertEqual(table.verdict(subject: key(102), root: root), .yes)
    }

    func testExecOfTheRootKeepsTheRootsDescendants() {
        let root = key(100, 1)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: key(101)),
            .exec(before: root, after: key(100, 2), parent: nil),
        ])
        XCTAssertEqual(table.verdict(subject: key(101), root: root), .yes)
        XCTAssertEqual(table.verdict(subject: key(101), root: key(100, 2)), .yes)
    }

    func testSpawnWithoutAForkEventTakesTheNamedParent() {
        let root = key(100)
        let table = replay([
            .fork(parent: launchd, child: root),
            .exec(before: key(101, 1), after: key(101, 2), parent: root),
        ])
        XCTAssertEqual(table.verdict(subject: key(101, 2), root: root), .yes)
    }

    func testSpawnWithoutAParentIsUnprovable() {
        let root = key(100)
        let table = replay([
            .fork(parent: launchd, child: root),
            .exec(before: key(101, 1), after: key(101, 2), parent: nil),
        ])
        XCTAssertEqual(table.verdict(subject: key(101, 2), root: root), .unknown)
    }

    func testExitRemovesTheWholeChain() {
        let table = replay([
            .fork(parent: launchd, child: key(100)),
            .fork(parent: key(100), child: key(101)),
            .fork(parent: key(101), child: key(102)),
            .exit(key(101)),
            .exit(key(100)),
        ])
        // launchd, the dead 101 and 100 stay for the live 102.
        XCTAssertEqual(table.count, 4)
        table.apply(.exit(key(102)))
        // Only launchd, which never exits, is left.
        XCTAssertEqual(table.count, 1)
    }

    func testExitOfAnUnknownProcessChangesNothing() {
        let table = replay([.fork(parent: launchd, child: key(100))])
        let before = table.count
        table.apply(.exit(key(999)))
        XCTAssertEqual(table.count, before)
    }

    func testAnExecedProcessExitsUnderEitherKey() {
        let table = replay([
            .fork(parent: launchd, child: key(100, 1)),
            .exec(before: key(100, 1), after: key(100, 2), parent: nil),
            .exit(key(100, 2)),
        ])
        XCTAssertEqual(table.count, 1)
        XCTAssertEqual(table.verdict(subject: key(100, 1), root: launchd), .unknown)
    }

    func testProcessesThatPredateTheTableAreUnknown() {
        // 200 was running before the table: its parent was never seen.
        let table = replay([
            .fork(parent: key(200), child: key(201)),
            .fork(parent: launchd, child: key(300)),
        ])
        XCTAssertEqual(table.verdict(subject: key(201), root: key(300)), .unknown)
        XCTAssertEqual(table.verdict(subject: key(201), root: key(200)), .yes)
        XCTAssertEqual(table.verdict(subject: key(999), root: key(300)), .unknown)
        XCTAssertEqual(table.verdict(subject: key(300), root: key(999)), .unknown)
    }

    func testAMissedExitDoesNotLetAReusedKeyKeepTheOldParent() {
        let root = key(100)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: key(101)),
            // The exit of 101 was missed; the same key forks again elsewhere.
            .fork(parent: launchd, child: key(101)),
        ])
        XCTAssertEqual(table.verdict(subject: key(101), root: root), .no)
    }

    func testAFullTableRecordsNothingMoreAndSaysUnknown() {
        let table = LineageTable(capacity: 3)
        table.apply([
            .fork(parent: launchd, child: key(100)),
            .fork(parent: key(100), child: key(101)),
            .fork(parent: key(101), child: key(102)),
        ])
        XCTAssertEqual(table.count, 3)
        XCTAssertEqual(table.droppedCount, 1)
        XCTAssertEqual(table.verdict(subject: key(102), root: key(100)), .unknown)
        XCTAssertEqual(table.verdict(subject: key(101), root: key(100)), .yes)
    }

    func testAVeryDeepChainIsFollowedToTheLimit() {
        let table = LineageTable()
        table.apply(.fork(parent: launchd, child: key(10)))
        for i in 11..<(11 + 3000) {
            table.apply(.fork(parent: key(Int32(i - 1)), child: key(Int32(i))))
        }
        XCTAssertEqual(table.verdict(subject: key(3010), root: key(10)), .yes)
    }
}

final class LineageBoundsTests: XCTestCase {
    func testASweepRemovesProcessesWhoseExitWasLost() {
        let root = key(100)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: key(101)),
            .fork(parent: root, child: key(102)),
        ])
        table.noteLost(3)
        XCTAssertTrue(table.takeSweepRequest())
        XCTAssertFalse(table.takeSweepRequest(), "a request is taken once")
        let removed = table.sweep { $0 != key(102) }
        // Only 102 is gone.
        XCTAssertEqual(removed, 1)
        XCTAssertEqual(table.verdict(subject: key(102), root: root), .unknown)
        XCTAssertEqual(table.verdict(subject: key(101), root: root), .yes)
        XCTAssertEqual(table.droppedCount, 3)
    }

    func testASweepKeepsADeadParentWhileADescendantLives() {
        let root = key(100)
        let table = replay([
            .fork(parent: launchd, child: root),
            .fork(parent: root, child: key(101)),
        ])
        // The root's exit was lost; its child lives.
        table.sweep { $0 == key(101) || $0 == launchd }
        XCTAssertEqual(table.verdict(subject: key(101), root: root), .yes)
        table.sweep { $0 == launchd }
        XCTAssertEqual(table.count, 1)
    }

    func testAFullTableAsksForASweepAndRecordsAgainAfterIt() {
        let table = LineageTable(capacity: 3)
        table.apply([
            .fork(parent: launchd, child: key(100)),
            .fork(parent: key(100), child: key(101)),
            .fork(parent: key(100), child: key(102)),
        ])
        XCTAssertTrue(table.takeSweepRequest())
        table.sweep { $0 == launchd || $0 == key(100) }
        table.apply(.fork(parent: key(100), child: key(103)))
        XCTAssertEqual(table.verdict(subject: key(103), root: key(100)), .yes)
    }

    func testTombstonesAreCapped() {
        let table = LineageTable(capacity: 100, maxTombstones: 3)
        var events: [LineageEvent] = [.fork(parent: launchd, child: key(10))]
        for i in 11...20 {
            events.append(.fork(parent: key(Int32(i - 1)), child: key(Int32(i))))
        }
        // Every process but the last exits, so each is kept for the one below.
        for i in 10...19 { events.append(.exit(key(Int32(i)))) }
        table.apply(events)
        XCTAssertLessThanOrEqual(table.tombstoneCount, 3)
        // The chain was cut above the newest ancestors: the answer is unknown, not wrong.
        XCTAssertNotEqual(table.verdict(subject: key(20), root: key(10)), .yes)
        XCTAssertEqual(table.verdict(subject: key(20), root: key(17)), .yes)
    }
}

final class SweepGateTests: XCTestCase {
    func testOnlyOneSweepRunsAtATime() {
        let gate = SweepGate(minimumInterval: 1)
        XCTAssertTrue(gate.begin(now: 10))
        XCTAssertFalse(gate.begin(now: 10.1), "a sweep is already running")
        gate.finish(now: 10.5)
        XCTAssertFalse(gate.begin(now: 10.9), "too soon after the last one")
        XCTAssertTrue(gate.begin(now: 11.6))
    }

    func testAFloodOfRequestsStartsOneSweep() {
        let gate = SweepGate(minimumInterval: 1)
        var started = 0
        for i in 0..<1000 where gate.begin(now: 5 + Double(i) * 0.0001) { started += 1 }
        XCTAssertEqual(started, 1)
    }
}

final class SequenceWatchTests: XCTestCase {
    func testAContiguousSeriesMissesNothing() {
        var watch = SequenceWatch()
        for i in 0..<5 {
            XCTAssertEqual(watch.observe(kind: 1, seq: UInt64(i), global: UInt64(i)), 0)
        }
    }

    func testAGapInTheGlobalSeriesIsCounted() {
        var watch = SequenceWatch()
        _ = watch.observe(kind: 1, seq: 0, global: 0)
        XCTAssertEqual(watch.observe(kind: 1, seq: 1, global: 4), 3)
    }

    func testAGapInOneEventTypeIsCounted() {
        var watch = SequenceWatch()
        _ = watch.observe(kind: 1, seq: 0, global: 0)
        _ = watch.observe(kind: 2, seq: 0, global: 1)
        XCTAssertEqual(watch.observe(kind: 1, seq: 3, global: 2), 2)
    }

    func testWithoutAGlobalNumberOnlyTheKindSeriesCounts() {
        var watch = SequenceWatch()
        _ = watch.observe(kind: 1, seq: 0, global: nil)
        XCTAssertEqual(watch.observe(kind: 1, seq: 3, global: nil), 2)
        XCTAssertEqual(watch.observe(kind: 2, seq: 9, global: nil), 0)
    }

    func testARestartedSeriesIsNotAGap() {
        var watch = SequenceWatch()
        _ = watch.observe(kind: 1, seq: 10, global: 10)
        XCTAssertEqual(watch.observe(kind: 1, seq: 0, global: 0), 0)
    }
}

final class LineageProtocolTests: XCTestCase {
    func testAKeyFromTheWire() {
        XCTAssertEqual(LineageProtocol.key(pid: 42, version: 7), key(42, 7))
    }

    func testValuesThatCannotBeAProcessAreRefused() {
        XCTAssertNil(LineageProtocol.key(pid: 0, version: 1))
        XCTAssertNil(LineageProtocol.key(pid: -3, version: 1))
        XCTAssertNil(LineageProtocol.key(pid: Int64(Int32.max) + 1, version: 1))
        XCTAssertNil(LineageProtocol.key(pid: 42, version: -1))
        XCTAssertNil(LineageProtocol.key(pid: 42, version: Int64(UInt32.max) + 1))
    }

    func testVerdictsKeepTheirWireValues() {
        XCTAssertEqual(Verdict.yes.rawValue, 1)
        XCTAssertEqual(Verdict.no.rawValue, 0)
        XCTAssertEqual(Verdict.unknown.rawValue, -1)
    }
}
