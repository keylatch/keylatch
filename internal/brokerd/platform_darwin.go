package brokerd

// DefaultStateRoot is where the LaunchDaemon keeps its state. The directory is
// owned by the _keylatch account and private to it.
const DefaultStateRoot = "/var/db/keylatch"

// DefaultSocket is the socket the clients connect to. launchd makes it, in a
// directory the _keylatch account cannot write, and passes the listener to the
// daemon.
const DefaultSocket = macBrokerSocket

const presenceHint = "run 'sudo keylatch setup broker' to load the presence helper"
