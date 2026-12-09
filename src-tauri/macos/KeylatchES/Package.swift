// swift-tools-version:5.9
import PackageDescription

// KeylatchLineage is Foundation only, so its tests run on any platform with a
// Swift toolchain. The system extension itself needs the macOS SDK.
var products: [Product] = [
    .library(name: "KeylatchLineage", targets: ["KeylatchLineage"]),
]
var targets: [Target] = [
    .target(name: "KeylatchLineage"),
    .testTarget(name: "KeylatchLineageTests", dependencies: ["KeylatchLineage"]),
]

#if os(macOS)
products.append(.executable(name: "KeylatchES", targets: ["KeylatchES"]))
// The EndpointSecurity module no longer autolinks its library on current SDKs.
targets.append(.executableTarget(
    name: "KeylatchES",
    dependencies: ["KeylatchLineage"],
    linkerSettings: [.linkedLibrary("EndpointSecurity")]
))
#endif

let package = Package(
    name: "KeylatchES",
    platforms: [.macOS(.v12)],
    products: products,
    targets: targets
)
