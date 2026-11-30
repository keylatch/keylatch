package brokerapi

// HandleOffer is what a Windows client sends after the broker answers
// CodeSendFiles: the client's own process id and the values of the handles, in
// the client's handle table, that the broker duplicates out of it. The broker
// accepts the offer only when PID is the process that holds the pipe
// connection.
type HandleOffer struct {
	PID     uint32   `json:"pid"`
	Handles []uint64 `json:"handles"`
}
