// Package oskeystoretest holds an in-memory oskeystore.Store and the contract every store must meet.
package oskeystoretest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/keylatch/keylatch/internal/oskeystore"
)

// Fake is an in-memory store. The zero value is not usable; call NewFake.
type Fake struct {
	// MaxValue rejects larger values with ErrTooLarge when above zero.
	MaxValue int

	mu       sync.Mutex
	name     string
	items    map[oskeystore.Item][]byte
	foreign  map[oskeystore.Item]bool
	approve  bool
	failNext map[string][]error
	reads    int
}

// NewFake returns an empty store named "fake".
func NewFake() *Fake {
	return &Fake{
		name:     "fake",
		items:    map[oskeystore.Item][]byte{},
		foreign:  map[oskeystore.Item]bool{},
		failNext: map[string][]error{},
	}
}

// Foreign marks item as owned by another binary: Get needs a prompt and Readable returns ErrDenied.
// Set over it keeps it foreign, as an update keeps the old access list; only Delete then Set makes it ours.
func (f *Fake) Foreign(item oskeystore.Item) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.foreign[item] = true
}

// ApprovePrompts makes Get succeed on foreign items, as if the user clicked Allow.
func (f *Fake) ApprovePrompts(ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.approve = ok
}

// FailNext makes the next call of op ("get", "set", "delete", "list") return err.
func (f *Fake) FailNext(op string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext[op] = append(f.failNext[op], err)
}

// ValueReads counts the Get calls that returned a value.
func (f *Fake) ValueReads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

func (f *Fake) Name() string { return f.name }

func (f *Fake) fail(op string) error {
	q := f.failNext[op]
	if len(q) == 0 {
		return nil
	}
	f.failNext[op] = q[1:]
	return q[0]
}

func validName(n string) bool {
	return n != "" && utf8.ValidString(n) && !strings.ContainsRune(n, 0)
}

func checkNames(service, account string) error {
	if !validName(service) || !validName(account) {
		return errors.New("oskeystoretest: service and account must be non-empty UTF-8 without NUL")
	}
	return nil
}

func (f *Fake) Get(ctx context.Context, service, account string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkNames(service, account); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("get"); err != nil {
		return nil, err
	}
	it := oskeystore.Item{Service: service, Account: account}
	v, ok := f.items[it]
	if !ok {
		return nil, oskeystore.ErrNotFound
	}
	if f.foreign[it] && !f.approve {
		return nil, oskeystore.ErrDenied
	}
	f.reads++
	return slices.Clone(v), nil
}

func (f *Fake) Set(ctx context.Context, service, account string, value []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkNames(service, account); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("set"); err != nil {
		return err
	}
	if f.MaxValue > 0 && len(value) > f.MaxValue {
		return oskeystore.ErrTooLarge
	}
	it := oskeystore.Item{Service: service, Account: account}
	f.items[it] = slices.Clone(value)
	return nil
}

func (f *Fake) Delete(ctx context.Context, service, account string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkNames(service, account); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("delete"); err != nil {
		return err
	}
	it := oskeystore.Item{Service: service, Account: account}
	if _, ok := f.items[it]; !ok {
		return oskeystore.ErrNotFound
	}
	delete(f.items, it)
	delete(f.foreign, it)
	return nil
}

func (f *Fake) List(ctx context.Context, service string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validName(service) {
		return nil, errors.New("oskeystoretest: service must be non-empty UTF-8 without NUL")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("list"); err != nil {
		return nil, err
	}
	var out []string
	for it := range f.items {
		if it.Service == service {
			out = append(out, it.Account)
		}
	}
	slices.Sort(out)
	return out, nil
}

// Readable reports ErrDenied for foreign items, ErrNotFound for missing ones, without counting a read.
func (f *Fake) Readable(ctx context.Context, service, account string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkNames(service, account); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	it := oskeystore.Item{Service: service, Account: account}
	if _, ok := f.items[it]; !ok {
		return oskeystore.ErrNotFound
	}
	if f.foreign[it] {
		return oskeystore.ErrDenied
	}
	return nil
}
