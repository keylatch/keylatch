package main

import "time"

// sessionLease is how long a placeholder or adapter session lives without a
// renewal from the run that holds it. A client renews it for as long as its
// child runs, so a run is not cut off at a fixed age, and the session of a
// client that died ends within one lease.
const sessionLease = 5 * time.Minute
