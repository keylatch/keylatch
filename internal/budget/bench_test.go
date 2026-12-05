package budget

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// BenchmarkCheckAndRecord measures the cost a budgeted request adds: one
// check and one appended log line.
func BenchmarkCheckAndRecord(b *testing.B) {
	c, err := Open(b.TempDir(), Options{Retention: time.Hour})
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l := Limit{Key: Key{Actor: "alice", Connection: "github", Rule: fmt.Sprintf("r%d", i%64)}, Max: 1 << 30, Window: time.Hour}
		if err := c.CheckAndRecord(ctx, l); err != nil {
			b.Fatal(err)
		}
	}
}
