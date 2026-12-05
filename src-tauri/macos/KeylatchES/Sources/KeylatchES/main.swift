import EndpointSecurity
import Foundation
import KeylatchLineage
import os

// The system extension: an Endpoint Security client that follows fork, exec and
// exit, and a Mach service that tells the broker whether a process descends
// from the process that launched an agent harness.

private let log = Logger(subsystem: "com.keylatch.app.endpointsecurity", category: "extension")

private func fail(_ message: String, code: Int32) -> Never {
    log.error("\(message, privacy: .public)")
    exit(code)
}

let info = Bundle.main.infoDictionary ?? [:]
guard let serviceName = info["NSEndpointSecurityMachServiceName"] as? String, !serviceName.isEmpty else {
    fail("the bundle names no Mach service", code: EX_CONFIG)
}
// The broker's code requirement is stamped into the bundle when it is built
// with a team. Without one the service has nobody it may answer.
guard let brokerRequirement = info["KeylatchBrokerRequirement"] as? String, !brokerRequirement.isEmpty else {
    fail("the bundle carries no code requirement for the broker", code: EX_CONFIG)
}

let table = LineageTable()

var client: OpaquePointer?
let created = es_new_client(&client) { _, message in
    if let event = LineageEvents.event(from: message) {
        table.apply(event)
    }
}
guard created == ES_NEW_CLIENT_RESULT_SUCCESS, let client else {
    fail("the Endpoint Security client was refused (\(created.rawValue)); the extension needs approval and Full Disk Access", code: EX_UNAVAILABLE)
}

let events = [ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_EXIT]
guard es_subscribe(client, events, UInt32(events.count)) == ES_RETURN_SUCCESS else {
    fail("the Endpoint Security client could not subscribe", code: EX_UNAVAILABLE)
}

guard let service = LineageService(name: serviceName, requirement: brokerRequirement, table: table) else {
    fail("the code requirement for the broker is not valid", code: EX_CONFIG)
}
service.start()
log.info("following fork, exec and exit; answering on \(serviceName, privacy: .public)")
dispatchMain()
