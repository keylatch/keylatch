package paths

// BrokerUser is the OS account the system broker runs under. macOS reserves
// the leading underscore for service accounts.
const BrokerUser = "_keylatch"

// defaultBrokerSocket is made by launchd in /var/run, which only root can
// write: the broker's account can neither remove the socket nor put another in
// its place.
const defaultBrokerSocket = "/var/run/dev.keylatch.broker.sock"
