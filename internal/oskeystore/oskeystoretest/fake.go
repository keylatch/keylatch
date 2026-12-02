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

// Fake is an in-memory store. The zero value is not usable; call NewFake, NewPromptFake or NewPair.
type Fake struct {
	// MaxValue rejects larger values with ErrTooLarge when above zero.
	MaxValue int

	*state
	name        string
	promptStore bool
}

// state is what the views of one keychain share.
type state struct {
	mu       sync.Mutex
	items    map[oskeystore.Item][]byte
	foreign  map[oskeystore.Item]bool
	approve  bool
	failNext map[string][]error
	reads    int

	prompting  map[oskeystore.Item]bool
	protection map[oskeystore.Item]oskeystore.Protection
	deny       bool
	prompts    int
}

func newState() *state {
	return &state{
		items:      map[oskeystore.Item][]byte{},
		foreign:    map[oskeystore.Item]bool{},
		failNext:   map[string][]error{},
		prompting:  map[oskeystore.Item]bool{},
		protection: map[oskeystore.Item]oskeystore.Protection{},
	}
}

// NewFake returns an empty store named "fake".
func NewFake() *Fake { return &Fake{name: "fake", state: newState()} }

// NewPromptFake returns a store that behaves like the macOS password-on-read store: every item Set
// creates asks for the keychain password on each Get, and Set refuses to overwrite an item.
func NewPromptFake() *Fake {
	f := NewFake()
	f.promptStore = true
	return f
}

// NewPair returns the plain and the password-on-read view of one keychain, as the macOS stores are:
// both see the same items, List, Delete and Get, and differ in what Set creates. The plain view updates
// an item in place, keeping its access list, and refuses the protected vault identity service; the
// password-on-read view creates items that prompt on every read and refuses to overwrite.
func NewPair() (plain, prompt *Fake) {
	s := newState()
	return &Fake{name: "fake", state: s}, &Fake{name: "fake", state: s, promptStore: true}
}

// PromptView returns the password-on-read view of the keychain f is a view of.
func (f *Fake) PromptView() *Fake { return &Fake{name: f.name, state: f.state, promptStore: true} }

// ReadsNeedPassword is true for the password-on-read view.
func (f *Fake) ReadsNeedPassword() bool { return f.promptStore }

// PromptOnRead makes item ask for a password on every read: Readable gives ErrDenied and Get counts a prompt.
func (f *Fake) PromptOnRead(item oskeystore.Item) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prompting[item] = true
}

// DenyPrompts makes a Get that prompts return ErrDenied, as it does when the session cannot show the dialog.
func (f *Fake) DenyPrompts(deny bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deny = deny
}

// SetProtection fixes what Protection reports for item. An item that is not password-on-read is read
// without a prompt, as the OS releases it.
func (f *Fake) SetProtection(item oskeystore.Item, p oskeystore.Protection) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.protection[item] = p
	if p != oskeystore.ProtectionPasswordOnRead {
		delete(f.prompting, item)
	}
}

// Prompts counts the Get calls that asked for a password, answered or not.
func (f *Fake) Prompts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.prompts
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
	if f.prompting[it] {
		f.prompts++
		if f.deny {
			return nil, oskeystore.ErrDenied
		}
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
	_, exists := f.items[it]
	switch {
	case f.promptStore && exists:
		return oskeystore.ErrExists
	case f.promptStore:
		f.prompting[it] = true
	case service == oskeystore.ServiceProtectedVaultIdentity:
		return errors.New("oskeystoretest: the plain store never creates the protected vault identity")
	}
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
	delete(f.prompting, it)
	delete(f.protection, it)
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
	if f.foreign[it] || f.prompting[it] {
		return oskeystore.ErrDenied
	}
	return nil
}

// Protection reports what SetProtection fixed, else password-on-read for a prompting item and default otherwise.
func (f *Fake) Protection(ctx context.Context, service, account string) (oskeystore.Protection, error) {
	if err := ctx.Err(); err != nil {
		return oskeystore.ProtectionUnknown, err
	}
	if err := checkNames(service, account); err != nil {
		return oskeystore.ProtectionUnknown, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	it := oskeystore.Item{Service: service, Account: account}
	if _, ok := f.items[it]; !ok {
		return oskeystore.ProtectionUnknown, oskeystore.ErrNotFound
	}
	if p, ok := f.protection[it]; ok {
		return p, nil
	}
	if f.prompting[it] {
		return oskeystore.ProtectionPasswordOnRead, nil
	}
	return oskeystore.ProtectionDefault, nil
}
