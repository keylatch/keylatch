//go:build !darwin

package contained

// MinUserUID is the lowest account a launcher that switches accounts starts a
// run as, the broker's range (brokerd.DefaultMinUID).
const MinUserUID = 1000
