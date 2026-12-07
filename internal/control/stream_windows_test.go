//go:build windows

package control

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/childstore"
)

const storeCanary = "canary-store-handoff-3f9a"

type canarySource struct{}

func (canarySource) Get(context.Context, string) ([]byte, backend.Meta, error) {
	return []byte(storeCanary), backend.Meta{}, nil
}

func (canarySource) List(context.Context, string) ([]backend.Entry, error) { return nil, nil }
func (canarySource) ExpiresAt(context.Context, string) (*time.Time, error) { return nil, nil }

// TestStoreHandleChild is the process the tests below start: it reads one value
// through the handle named in the environment and prints the outcome.
func TestStoreHandleChild(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_STORE_CHILD") != "1" {
		t.Skip("runs only as a child of the store hand-off tests")
	}
	st, ok, err := childstore.FromEnv(os.Getenv)
	if err != nil || !ok {
		fmt.Println("no-store")
		return
	}
	v, _, err := st.Get(context.Background(), "any")
	if err != nil {
		fmt.Println("no-store")
		return
	}
	fmt.Println("value:" + string(v))
}

func storeChild(handle string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreHandleChild$", "-test.v")
	cmd.Env = append(os.Environ(), "KEYLATCH_TEST_STORE_CHILD=1", childstore.EnvFD+"="+handle)
	return cmd
}

func TestStartWithStoreInheritsOnlyTheListedHandle(t *testing.T) {
	conn, child, err := childstore.Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer child.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go childstore.Serve(ctx, conn, canarySource{})

	// While the handle is inheritable, siblings started at the same time with
	// no handle list never receive it, even though they are given the value.
	restore, err := childstore.Inheritable(child)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make([]string, 4)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := storeChild(storeEnvValue(child)).CombinedOutput()
			results[i] = string(out)
			if err != nil {
				results[i] += "\nerror: " + err.Error()
			}
		}()
	}
	wg.Wait()
	restore()
	for _, out := range results {
		if strings.Contains(out, storeCanary) || !strings.Contains(out, "no-store") || strings.Contains(out, "error:") {
			t.Fatalf("a sibling used the store handle:\n%s", out)
		}
	}

	cmd := storeChild(storeEnvValue(child))
	var out strings.Builder
	cmd.Stdout = &out
	if err := startWithStore(cmd, child); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "value:"+storeCanary) {
		t.Fatalf("the child did not get the store:\n%s", out.String())
	}

	// After the start the handle is private again, so a later start that lists
	// no handles cannot inherit it.
	late := storeChild(storeEnvValue(child))
	if out, err := late.CombinedOutput(); err != nil || strings.Contains(string(out), storeCanary) {
		t.Fatalf("a later child used the store handle: %v\n%s", err, out)
	}
}
