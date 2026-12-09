package mdbx

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"runtime"
	"slices"
	"sync"
	"testing"
)

const (
	textReservationInput    = "invalid storage operation reservation input"
	textReservationCapacity = "storage operation reservation capacity unavailable"
)

type reservationRow struct {
	label string
	run   func(t *testing.T, label string)
}

func TestOperationReservationCapacityIdentity(t *testing.T) {
	for _, row := range []struct {
		name string
		err  error
		want bool
	}{
		{"direct", errOperationReservationCapacity, true},
		{"nil", nil, false},
		{"input", errOperationReservationInput, false},
		{"wrapped", fmt.Errorf("wrapped: %w", errOperationReservationCapacity), false},
		{"joined", errors.Join(errOperationReservationCapacity), false},
		{"same text", errors.New("storage operation reservation capacity unavailable"), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := IsOperationReservationCapacity(row.err); got != row.want {
				t.Fatalf("capacity identity=%v, want %v", got, row.want)
			}
		})
	}
}

func reservationRows(t *testing.T, rows []reservationRow) {
	t.Helper()
	for _, row := range rows {
		t.Run(row.label, func(t *testing.T) { row.run(t, row.label) })
	}
}

func reservationOwner(t *testing.T, limit uint64) *OperationReservationOwner {
	t.Helper()
	owner, err := NewOperationReservationOwner(limit)
	if err != nil || owner == nil {
		t.Fatalf("%s: owner(%d): %v %v", t.Name(), limit, owner, err)
	}
	return owner
}

// Spec literals (RUBIN_COMPACT_BLOCKS §10): LANE_MAX, TREE_LANE_MAX and R_MIN = R_DEFAULT.
const (
	specLaneMax     uint64 = 154611183
	specTreeLaneMax uint64 = 402653184
	specRMin        uint64 = 805306368
)

// reservationFill holds bytes on owner, in legacy charges of at most LANE_MAX, until t's cleanup.
func reservationFill(t *testing.T, owner *OperationReservationOwner, bytes uint64) {
	t.Helper()
	hold, entered := make(chan struct{}), make(chan error)
	var wg sync.WaitGroup
	t.Cleanup(func() { close(hold); wg.Wait() })
	for bytes > 0 {
		chunk := min(bytes, specLaneMax)
		bytes -= chunk
		wg.Go(func() {
			if err := owner.WithReservation(chunk, func() error { entered <- nil; <-hold; return nil }); err != nil {
				entered <- err
			}
		})
		if err := <-entered; err != nil {
			t.Fatalf("%s: reservation filler %d: %v", t.Name(), chunk, err)
		}
	}
}

// reservationFilled returns an R_MIN owner whose free remainder is exactly remaining for t's lifetime.
func reservationFilled(t *testing.T, remaining uint64) *OperationReservationOwner {
	t.Helper()
	owner := reservationOwner(t, specRMin)
	reservationFill(t, owner, specRMin-remaining)
	return owner
}

func wantReservationSentinel(t *testing.T, label string, got, want error, text string) {
	t.Helper()
	if got != want || got.Error() != text { //nolint:errorlint // Exact sentinel identity is the contract.
		t.Fatalf("%s: err=%v, want %q", label, got, text)
	}
}

// reservationAdmitted reports whether owner admits bytes through one counted callback; a refusal runs none.
func reservationAdmitted(t *testing.T, label string, owner *OperationReservationOwner, bytes uint64) bool {
	t.Helper()
	calls := 0
	err := owner.WithReservation(bytes, func() error { calls++; return nil })
	if err == nil {
		if calls != 1 {
			t.Fatalf("%s: admitted bytes %d ran the callback %d times", label, bytes, calls)
		}
		return true
	}
	wantReservationSentinel(t, label, err, errOperationReservationCapacity, textReservationCapacity)
	if calls != 0 {
		t.Fatalf("%s: refused bytes %d ran the callback %d times", label, bytes, calls)
	}
	return false
}

func reservationMustAdmit(t *testing.T, label string, owner *OperationReservationOwner, bytes uint64) {
	t.Helper()
	if !reservationAdmitted(t, label, owner, bytes) {
		t.Fatalf("%s: bytes %d refused", label, bytes)
	}
}

// reservationMustRefuse requires a refusal that leaves the live counter unchanged.
func reservationMustRefuse(t *testing.T, label string, owner *OperationReservationOwner, bytes uint64) {
	t.Helper()
	before := reservationLive(owner)
	if reservationAdmitted(t, label, owner, bytes) {
		t.Fatalf("%s: bytes %d admitted", label, bytes)
	}
	if after := reservationLive(owner); after != before {
		t.Fatalf("%s: refusal of bytes %d changed live %d to %d", label, bytes, before, after)
	}
}

// reservationNested admits each weight in order and runs inner while all of them are live.
func reservationNested(t *testing.T, label string, owner *OperationReservationOwner, weights []uint64, inner func()) {
	t.Helper()
	if len(weights) == 0 {
		inner()
		return
	}
	calls := 0
	err := owner.WithReservation(weights[0], func() error {
		calls++
		reservationNested(t, label, owner, weights[1:], inner)
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("%s: weight %d err=%v calls=%d", label, weights[0], err, calls)
	}
}

func reservationReserve(t *testing.T, label string, owner *OperationReservationOwner, bytes uint64) operationReservationToken {
	t.Helper()
	token, err := owner.shared.reserve(nil, bytes)
	if err != nil || token.grant == nil {
		t.Fatalf("%s: reserve(%d): %+v %v", label, bytes, token, err)
	}
	return token
}

func reservationLive(owner *OperationReservationOwner) uint64 {
	owner.shared.mu.Lock()
	defer owner.shared.mu.Unlock()
	return owner.shared.live
}

// reservationInjectLive overwrites the live counter under the owner mutex.
func reservationInjectLive(owner *OperationReservationOwner, live uint64) {
	owner.shared.mu.Lock()
	defer owner.shared.mu.Unlock()
	owner.shared.live = live
}

func TestOperationReservationOwnerConfiguration(t *testing.T) {
	reservationRows(t, []reservationRow{
		{"A6 legacy budget literal", func(t *testing.T, label string) {
			if MaxOperationDataBytes != 154611151 {
				t.Fatalf("%s: MaxOperationDataBytes=%d", label, MaxOperationDataBytes)
			}
		}},
		{"A1 constructor admits every limit", func(t *testing.T, label string) {
			for _, limit := range []uint64{0, 1, 154611151, 805306367, 805306368, 18446744073709551615} {
				t.Run(fmt.Sprintf("A1 constructor limit %d", limit), func(t *testing.T) {
					owner, err := NewOperationReservationOwner(limit)
					if err != nil || owner == nil || owner.shared.limit != limit || reservationLive(owner) != 0 {
						t.Fatalf("%s: limit %d: %v %v", label, limit, owner, err)
					}
				})
			}
		}},
		{"A1 R_MIN admits legacy", func(t *testing.T, label string) {
			owner := reservationOwner(t, specRMin)
			reservationMustAdmit(t, label, owner, 0)
			reservationMustAdmit(t, label, owner, specLaneMax)
		}},
		{"A1 maximum admits tree", func(t *testing.T, label string) {
			accountRun(t, label, reservationOwner(t, 18446744073709551615), TreeOperation, func(a *OperationAccount) {
				accountMustAdmit(t, label, a, specTreeLaneMax, func() {})
			})
		}},
	})
}

func TestOperationReservationOwnerBounds(t *testing.T) {
	full := []uint64{154611151, 154611151, 1}
	reservationRows(t, []reservationRow{
		{"bounds zero bytes", func(t *testing.T, label string) { reservationMustAdmit(t, label, reservationFilled(t, 154611151), 0) }},
		{"bounds one byte", func(t *testing.T, label string) { reservationMustAdmit(t, label, reservationFilled(t, 154611151), 1) }},
		{"bounds per-operation exact", func(t *testing.T, label string) {
			reservationMustAdmit(t, label, reservationFilled(t, 309222303), 154611183)
		}},
		{"bounds aggregate exact", func(t *testing.T, label string) {
			inner := 0
			reservationNested(t, label, reservationFilled(t, 309222303), full, func() { inner++ })
			if inner != 1 {
				t.Fatalf("%s: inner=%d", label, inner)
			}
		}},
		{"bounds per-operation one-over", func(t *testing.T, label string) {
			owner := reservationFilled(t, 309222303)
			for _, bytes := range []uint64{154611184, 18446744073709551615} {
				reservationMustRefuse(t, label, owner, bytes)
			}
			reservationNested(t, label, owner, full, func() {})
		}},
		{"bounds aggregate one-over", func(t *testing.T, label string) {
			owner := reservationFilled(t, 309222303)
			reservationNested(t, label, owner, full, func() { reservationMustRefuse(t, label, owner, 1) })
		}},
		{"bounds aggregate reuse after release", func(t *testing.T, label string) {
			owner := reservationFilled(t, 309222303)
			reservationNested(t, label, owner, full[:2], func() {
				reservationNested(t, label, owner, full[2:], func() {})
				reservationMustAdmit(t, label, owner, 1)
			})
			reservationNested(t, label, owner, full, func() {})
		}},
		{"bounds overflow witness", func(t *testing.T, label string) {
			owner := reservationOwner(t, 18446744073709551615)
			// The sum 18446744073709551614+2 has no public construction, so the live counter
			// is injected under the owner mutex and restored afterwards.
			reservationInjectLive(owner, 18446744073709551614)
			reservationMustAdmit(t, label, owner, 1)
			reservationMustRefuse(t, label, owner, 2)
			reservationInjectLive(owner, 0)
			reservationMustAdmit(t, label, owner, 154611183)
		}},
		{"bounds live above limit", func(t *testing.T, label string) {
			owner := reservationFilled(t, 154611151)
			reservationInjectLive(owner, 650695217+154611152)
			reservationMustRefuse(t, label, owner, 0)
			reservationInjectLive(owner, 650695217)
			reservationMustAdmit(t, label, owner, 154611151)
		}},
		{"R3 live at limit", func(t *testing.T, label string) {
			owner := reservationOwner(t, specRMin)
			reservationInjectLive(owner, 805306368)
			reservationMustRefuse(t, label, owner, 1)
			accountRun(t, label, owner, TreeOperation, func(a *OperationAccount) { accountMustRefuse(t, label, a, 1) })
			reservationInjectLive(owner, 805306363)
			reservationMustRefuse(t, label, owner, 6)
			accountRun(t, label, owner, TreeOperation, func(a *OperationAccount) {
				accountMustRefuse(t, label, a, 6)
				accountMustAdmit(t, label, a, 5, func() {})
			})
			reservationInjectLive(owner, 0)
		}},
	})
}

func TestOperationReservationOwnerOrder(t *testing.T) {
	invalid := func(owner *OperationReservationOwner) func(t *testing.T, label string) {
		return func(t *testing.T, label string) {
			calls := 0
			err := owner.WithReservation(1, func() error { calls++; return nil })
			wantReservationSentinel(t, label, err, errOperationReservationInput, textReservationInput)
			if calls != 0 {
				t.Fatalf("%s: callback ran %d times", label, calls)
			}
		}
	}
	reservationRows(t, []reservationRow{
		{"order nil owner", invalid(nil)},
		{"order zero-value owner", invalid(&OperationReservationOwner{})},
		{"order nil callback before capacity", func(t *testing.T, label string) {
			owner, none := reservationFilled(t, 154611151), 0
			for _, bytes := range []uint64{154611152, 1} {
				reservationInput(t, fmt.Sprintf("%s bytes %d", label, bytes), owner, &none, func(*testing.T) error { return owner.WithReservation(bytes, nil) })
			}
			reservationMustAdmit(t, label, owner, 154611151)
		}},
		{"order live charged during callback", func(t *testing.T, label string) {
			owner := reservationFilled(t, 154611151)
			reservationNested(t, label, owner, []uint64{100}, func() {
				reservationMustAdmit(t, label, owner, 154611051)
				reservationMustRefuse(t, label, owner, 154611052)
			})
		}},
		{"order no callback on refusal", func(t *testing.T, label string) {
			owner := reservationFilled(t, 154611151)
			reservationMustRefuse(t, label, owner, 154611152)
			reservationNested(t, label, owner, []uint64{154611151}, func() { reservationMustRefuse(t, label, owner, 1) })
			reservationMustAdmit(t, label, owner, 154611151)
		}},
	})
}

// reservationPanicCycle observes one panicking full-capacity callback from the frame that recovers it.
func reservationPanicCycle(t *testing.T, label string, value any) (recovered any, restored bool, calls int) {
	t.Helper()
	owner := reservationFilled(t, 154611151)
	defer func() {
		recovered = recover()
		restored = reservationAdmitted(t, label, owner, 154611151)
	}()
	_ = owner.WithReservation(154611151, func() error { calls++; panic(value) })
	return recovered, restored, calls
}

func TestOperationReservationOwnerLifecycle(t *testing.T) {
	direct := errors.New("direct")
	wrapped := fmt.Errorf("wrapped: %w", direct)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exit := func(want error, exit func(owner *OperationReservationOwner) error) func(t *testing.T, label string) {
		return func(t *testing.T, label string) {
			owner, calls := reservationFilled(t, 154611151), 0
			state := owner.shared
			got := owner.WithReservation(154611151, func() error { calls++; return exit(owner) })
			if got != want || calls != 1 { //nolint:errorlint // Exact callback error identity is the contract.
				t.Fatalf("%s: err=%v calls=%d", label, got, calls)
			}
			reservationMustAdmit(t, label, &OperationReservationOwner{shared: state}, 154611151)
		}
	}
	reservationRows(t, []reservationRow{
		{"lifecycle nil error", exit(nil, func(*OperationReservationOwner) error { return nil })},
		{"lifecycle direct error", exit(direct, func(*OperationReservationOwner) error { return direct })},
		{"lifecycle wrapped error", exit(wrapped, func(*OperationReservationOwner) error { return wrapped })},
		{"lifecycle canceled", exit(context.Canceled, func(*OperationReservationOwner) error { cancel(); return ctx.Err() })},
		{"lifecycle deadline", exit(context.DeadlineExceeded, func(*OperationReservationOwner) error { return context.DeadlineExceeded })},
		{"lifecycle panic identity", func(t *testing.T, label string) {
			value := &struct{ id int }{1}
			recovered, _, calls := reservationPanicCycle(t, label, value)
			if recovered != value || calls != 1 {
				t.Fatalf("%s: recovered=%v calls=%d", label, recovered, calls)
			}
		}},
		{"lifecycle live restored before panic", func(t *testing.T, label string) {
			if _, restored, _ := reservationPanicCycle(t, label, "value"); !restored {
				t.Fatalf("%s: capacity still charged at recovery", label)
			}
		}},
		{"lifecycle owner overwritten during callback", exit(nil, func(owner *OperationReservationOwner) error { *owner = OperationReservationOwner{}; return nil })},
	})
}

// reservationGoexitCycle observes one full-capacity callback that calls runtime.Goexit in a child goroutine.
func reservationGoexitCycle(owner *OperationReservationOwner) (returned bool, calls int) {
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = owner.WithReservation(154611151, func() error { calls++; runtime.Goexit(); return nil })
		returned = true
	})
	wg.Wait()
	return returned, calls
}

func TestOperationReservationOwnerGoexit(t *testing.T) {
	owner := reservationFilled(t, 154611151)
	for _, labels := range [][2]string{{"goexit child terminated", "goexit live restored"}, {"goexit capacity reusable", "goexit capacity reusable"}} {
		if returned, calls := reservationGoexitCycle(owner); returned || calls != 1 {
			t.Fatalf("%s: returned=%v calls=%d", labels[0], returned, calls)
		}
		reservationMustAdmit(t, labels[1], owner, 154611151)
	}
}

func TestOperationReservationOwnerIdentity(t *testing.T) {
	reservationRows(t, []reservationRow{
		{"identity duplicate release", func(t *testing.T, label string) {
			owner := reservationOwner(t, specRMin)
			token := reservationReserve(t, label, owner, 100)
			reservationReserve(t, label, owner, 100)
			if !owner.shared.release(token) || reservationLive(owner) != 100 {
				t.Fatalf("%s: first release left live=%d", label, reservationLive(owner))
			}
			if owner.shared.release(token) || reservationLive(owner) != 100 {
				t.Fatalf("%s: second release left live=%d", label, reservationLive(owner))
			}
		}},
		{"identity copied token after release", func(t *testing.T, label string) {
			owner := reservationOwner(t, specRMin)
			token := reservationReserve(t, label, owner, 100)
			reservationReserve(t, label, owner, 100)
			dup := token
			if !owner.shared.release(token) || owner.shared.release(dup) || reservationLive(owner) != 100 {
				t.Fatalf("%s: live=%d", label, reservationLive(owner))
			}
		}},
		{"identity foreign owner", func(t *testing.T, label string) {
			a, b := reservationOwner(t, specRMin), reservationOwner(t, specRMin)
			token := reservationReserve(t, label, a, 100)
			reservationReserve(t, label, b, 100)
			if b.shared.release(token) || reservationLive(a) != 100 || reservationLive(b) != 100 {
				t.Fatalf("%s: a=%d b=%d", label, reservationLive(a), reservationLive(b))
			}
			if !a.shared.release(token) || reservationLive(a) != 0 {
				t.Fatalf("%s: origin release left a=%d", label, reservationLive(a))
			}
		}},
		{"identity older owner", func(t *testing.T, label string) {
			older := reservationOwner(t, specRMin)
			token := reservationReserve(t, label, older, 100)
			newer := reservationFilled(t, 154611151)
			reservationMustAdmit(t, label, newer, 154611151)
			reservationReserve(t, label, newer, 100)
			if newer.shared.release(token) || reservationLive(newer) != 650695217+100 || reservationLive(older) != 100 {
				t.Fatalf("%s: newer=%d older=%d", label, reservationLive(newer), reservationLive(older))
			}
		}},
		{"identity zero token", func(t *testing.T, label string) {
			owner := reservationOwner(t, specRMin)
			reservationReserve(t, label, owner, 100)
			if owner.shared.release(operationReservationToken{}) || reservationLive(owner) != 100 {
				t.Fatalf("%s: live=%d", label, reservationLive(owner))
			}
		}},
		{"identity nil grant token", func(t *testing.T, label string) {
			owner := reservationOwner(t, specRMin)
			token := reservationReserve(t, label, owner, 100)
			if owner.shared.release(operationReservationToken{origin: token.origin}) || reservationLive(owner) != 100 {
				t.Fatalf("%s: live=%d", label, reservationLive(owner))
			}
		}},
		{"identity zero-byte token releases once", func(t *testing.T, label string) {
			owner := reservationOwner(t, specRMin)
			token := reservationReserve(t, label, owner, 0)
			if !owner.shared.release(token) || owner.shared.release(token) || reservationLive(owner) != 0 {
				t.Fatalf("%s: live=%d", label, reservationLive(owner))
			}
		}},
		{"identity owner copy shares aggregate", func(t *testing.T, label string) {
			owner := reservationFilled(t, 154611151)
			dup := *owner
			reservationNested(t, label, owner, []uint64{154611151}, func() { reservationMustRefuse(t, label, &dup, 1) })
			reservationMustAdmit(t, label, &dup, 154611151)
			token := reservationReserve(t, label, &dup, 100)
			if !owner.shared.release(token) || reservationLive(owner) != 650695217 {
				t.Fatalf("%s: live=%d", label, reservationLive(owner))
			}
		}},
		{"identity oversized token", func(t *testing.T, label string) {
			owner := reservationOwner(t, specRMin)
			token := reservationReserve(t, label, owner, 100)
			reservationInjectLive(owner, 50)
			if owner.shared.release(token) || reservationLive(owner) != 50 {
				t.Fatalf("%s: live=%d", label, reservationLive(owner))
			}
			reservationInjectLive(owner, 0)
		}},
	})
}

// reservationPartialWeights holds three concurrent reservations summing to the limit, probes one more byte, then releases.
func reservationPartialWeights(t *testing.T) {
	t.Helper()
	owner := reservationFilled(t, 309222303)
	hold, results := make(chan struct{}), make(chan error, 6)
	unhold := sync.OnceFunc(func() { close(hold) })
	defer unhold()
	coexist := func() {
		for range 3 {
			if err := <-results; err != nil {
				t.Fatalf("concurrent partial weights coexist: %v", err)
			}
		}
	}
	for _, weight := range []uint64{154611151, 154611151, 1} {
		go func() {
			results <- owner.WithReservation(weight, func() error { results <- nil; <-hold; return nil })
		}()
	}
	coexist()
	reservationMustRefuse(t, "concurrent partial weights exhaust", owner, 1)
	unhold()
	coexist()
	reservationNested(t, "concurrent partial weights reusable", owner, []uint64{154611151, 154611151, 1}, func() {})
}

func TestOperationReservationOwnerConcurrent(t *testing.T) {
	owner := reservationFilled(t, 154611151)
	dup := *owner
	handles := [2]*OperationReservationOwner{owner, &dup}
	start, unblock, outcomes := make(chan struct{}), make(chan struct{}), make(chan error, 16)
	unblockOnce := sync.OnceFunc(func() { close(unblock) })
	defer unblockOnce()
	for i := range 8 {
		go func() {
			<-start
			outcomes <- handles[i%2].WithReservation(154611151, func() error { outcomes <- nil; <-unblock; return nil })
		}()
	}
	close(start)
	entered := 0
	for range 8 {
		if err := <-outcomes; err == nil {
			entered++
		} else {
			wantReservationSentinel(t, "concurrent refusals are capacity", err, errOperationReservationCapacity, textReservationCapacity)
		}
	}
	if live := reservationLive(owner); entered != 1 || live != 650695217+154611151 {
		t.Fatalf("concurrent single admission: entered=%d live=%d", entered, live)
	}
	unblockOnce()
	if err := <-outcomes; err != nil {
		t.Fatalf("concurrent single admission: admitted result %v", err)
	}
	reservationMustAdmit(t, "concurrent single admission", owner, 154611151)
	reservationPartialWeights(t)
}

// reservationCensus is the parsed surface of one package file: imports, sorted exported
// top-level and method names, exported struct field names, storage identifiers and the
// MaxPrefixPageBytes value expression.
type reservationCensus struct {
	imports, exports, fields, storage []string
	sibling                           ast.Expr
}

func reservationParse(t *testing.T, name string) reservationCensus {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{"Store", "Reader", "ConfigV1", "Batch", "Mutation", "updateBudget", "DBI"}
	exported := func(names []string, idents ...*ast.Ident) []string {
		for _, ident := range idents {
			if ident != nil && ast.IsExported(ident.Name) {
				names = append(names, ident.Name)
			}
		}
		return names
	}
	var c reservationCensus
	for name := range file.Scope.Objects {
		c.exports = exported(c.exports, ast.NewIdent(name))
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ImportSpec:
			c.imports = append(c.imports, node.Path.Value)
		case *ast.FuncDecl:
			if node.Recv != nil {
				c.exports = exported(c.exports, node.Name)
			}
		case *ast.ValueSpec:
			if len(node.Values) == 1 && node.Names[0].Name == "MaxPrefixPageBytes" {
				c.sibling = node.Values[0]
			}
		case *ast.StructType:
			for _, field := range node.Fields.List {
				names := field.Names
				if len(names) == 0 { // An embedded field carries every identifier of its type expression.
					ast.Inspect(field.Type, func(n ast.Node) bool { ident, _ := n.(*ast.Ident); names = append(names, ident); return true })
				}
				c.fields = exported(c.fields, names...)
			}
		case *ast.Ident:
			if slices.Contains(forbidden, node.Name) {
				c.storage = append(c.storage, node.Name)
			}
		}
		return true
	})
	slices.Sort(c.exports)
	return c
}

func TestOperationReservationOwnerSurface(t *testing.T) {
	// The cgo-only MaxPrefixPageBytes is bound to this identifier by the cgo build; its value is the alias target's.
	sibling := reservationParse(t, "mdbx_cgo.go").sibling
	if alias, ok := sibling.(*ast.Ident); !ok || alias.Name != "MaxOperationDataBytes" || MaxOperationDataBytes != 154611151 {
		t.Fatalf("surface sibling alias: MaxPrefixPageBytes=%T %+v MaxOperationDataBytes=%d, want the identifier MaxOperationDataBytes = 154611151", sibling, sibling, MaxOperationDataBytes)
	}
	own := reservationParse(t, "operation_reservation.go")
	if !slices.Equal(own.imports, []string{`"errors"`, `"sync"`}) {
		t.Fatalf("surface imports: %v", own.imports)
	}
	if !slices.Equal(own.exports, []string{"IsLaneOperationV1", "IsOperationReservationCapacity", "LaneMaxBytes", "LaneOperation", "MaxOperationDataBytes", "MinReservationLimit", "NewOperationReservationOwner", "OperationAccount", "OperationKind", "OperationReservationOwner", "PrecheckV1", "TreeLaneMaxBytes", "TreeOperation", "WithGrowingReservationV1", "WithOperation", "WithPhaseReservationV1", "WithReservation", "WithReservation"}) {
		t.Fatalf("surface exports: %v", own.exports)
	}
	if len(own.fields) != 0 {
		t.Fatalf("surface opaque fields: %v", own.fields)
	}
	if len(own.storage) != 0 {
		t.Fatalf("surface no storage identifiers: %v", own.storage)
	}
}

// accountRun opens kind on owner and runs body with its account; WithOperation must return nil after one callback.
func accountRun(t *testing.T, label string, owner *OperationReservationOwner, kind OperationKind, body func(*OperationAccount)) {
	t.Helper()
	calls := 0
	if err := owner.WithOperation(kind, func(a *OperationAccount) error { calls++; body(a); return nil }); err != nil || calls != 1 {
		t.Fatalf("%s: WithOperation(%d) err=%v calls=%d", label, kind, err, calls)
	}
}

func accountHeld(a *OperationAccount) uint64 {
	held, _ := accountState(a)
	return held
}

// TestIsLaneOperationV1 pins the account-kind probe: true exactly for LaneOperation accounts,
// open or closed, and false for a nil, a zero-value and a TreeOperation account.
func TestIsLaneOperationV1(t *testing.T) {
	var nilAccount *OperationAccount
	zeroAccount := &OperationAccount{}
	if nilAccount.IsLaneOperationV1() || zeroAccount.IsLaneOperationV1() {
		t.Fatal("nil and zero-value accounts are not LaneOperation")
	}
	owner := reservationOwner(t, MinReservationLimit)
	accountRun(t, "open tree", owner, TreeOperation, func(a *OperationAccount) {
		if a.IsLaneOperationV1() {
			t.Fatal("open TreeOperation account reported as LaneOperation")
		}
	})
	accountRun(t, "open lane", owner, LaneOperation, func(a *OperationAccount) {
		if !a.IsLaneOperationV1() {
			t.Fatal("open LaneOperation account not reported")
		}
	})
	var closed *OperationAccount
	accountRun(t, "capture lane", owner, LaneOperation, func(a *OperationAccount) { closed = a })
	if !closed.IsLaneOperationV1() {
		t.Fatal("closed LaneOperation account not reported")
	}
}

// TestOperationPrecheckV1 protects the one gross replay charge, distinct from
// the retained ordinary-account tests: a subclaim release cannot fund a sibling.
func TestOperationPrecheckV1(t *testing.T) {
	t.Run("input", precheckInputV1)
	t.Run("ever_positive", precheckFreshV1)
	t.Run("capacity", precheckCapacityV1)
	t.Run("subclaims", precheckSubclaimsV1)
	t.Run("retained_close", precheckRetainedV1)
	t.Run("retained_token", precheckRetainedTokenV1)
	t.Run("retained_shrink", precheckRetainedShrinkV1)
	t.Run("concurrent", precheckConcurrentV1)
	t.Run("exits", precheckExitsV1)
}

type precheckStateV1 struct {
	live, held, gross uint64
	positive, closed  bool
}

func precheckSnapshotV1(a *OperationAccount) precheckStateV1 {
	s := a.shared.origin
	s.mu.Lock()
	defer s.mu.Unlock()
	return precheckStateV1{s.live, a.shared.held, a.shared.gross, a.shared.everPositive, a.shared.closed}
}

func precheckInputV1(t *testing.T) {
	for _, a := range []*OperationAccount{nil, {}} {
		for _, bytes := range []uint64{0, 1, 400000000} {
			wantReservationSentinel(t, "unopened", a.PrecheckV1(bytes), errOperationReservationInput, textReservationInput)
		}
	}
	owner := reservationOwner(t, 0)
	for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
		var saved *OperationAccount
		accountRun(t, "input before capacity", owner, kind, func(a *OperationAccount) {
			saved = a
			wantReservationSentinel(t, "zero before capacity", a.PrecheckV1(0), errOperationReservationInput, textReservationInput)
			if kind == LaneOperation {
				wantReservationSentinel(t, "kind before capacity", a.PrecheckV1(1), errOperationReservationInput, textReservationInput)
			}
			if reservationLive(owner) != 0 || accountHeld(a) != 0 || a.shared.everPositive || a.shared.gross != 0 {
				t.Fatal("input refusal changed fresh state")
			}
		})
		before := precheckSnapshotV1(saved)
		wantReservationSentinel(t, "closed before capacity", saved.PrecheckV1(1), errOperationReservationInput, textReservationInput)
		if after := precheckSnapshotV1(saved); after != before {
			t.Fatalf("closed refusal changed %+v to %+v", before, after)
		}
	}
}

func precheckFreshV1(t *testing.T) {
	for _, charge := range []string{"token", "hold"} {
		t.Run(charge, func(t *testing.T) {
			owner := reservationOwner(t, 805306368)
			accountRun(t, charge, owner, TreeOperation, func(a *OperationAccount) {
				if charge == "token" {
					holdOK(t, "zero token", a.WithReservation(0, func() error { return nil }))
					holdOK(t, "positive token", a.WithReservation(1, func() error { return nil }))
				} else {
					holdOK(t, "positive hold", a.withHold(func(h *operationHold) error {
						holdOK(t, "zero grow", h.grow(0))
						holdOK(t, "positive grow", h.grow(1))
						return h.shrink(1)
					}))
				}
				wantReservationSentinel(t, "released positive is not fresh", a.PrecheckV1(400000000), errOperationReservationInput, textReservationInput)
				if reservationLive(owner) != 0 || accountHeld(a) != 0 || a.shared.gross != 0 {
					t.Fatal("ever-positive input refusal changed counters")
				}
			})
		})
	}
	owner := reservationOwner(t, 805306368)
	accountRun(t, "positive token still held", owner, TreeOperation, func(a *OperationAccount) {
		holdOK(t, "ordinary positive token", a.WithReservation(1, func() error {
			before := precheckSnapshotV1(a)
			wantReservationSentinel(t, "held positive is not fresh", a.PrecheckV1(400000000), errOperationReservationInput, textReservationInput)
			if after := precheckSnapshotV1(a); before != after || before.held != 1 || !before.positive {
				t.Fatalf("held input refusal: %+v -> %+v", before, after)
			}
			return nil
		}))
	})
	accountRun(t, "fresh zero token", owner, TreeOperation, func(a *OperationAccount) {
		holdOK(t, "ordinary zero token", a.WithReservation(0, func() error { return nil }))
		if before := precheckSnapshotV1(a); before != (precheckStateV1{}) {
			t.Fatalf("zero token changed freshness: %+v", before)
		}
		holdOK(t, "fresh after zero token", a.PrecheckV1(400000000))
		if after := precheckSnapshotV1(a); after != (precheckStateV1{live: 400000000, gross: 400000000, positive: true}) {
			t.Fatalf("zero-token precheck: %+v", after)
		}
	})
	accountRun(t, "zero native hold", owner, TreeOperation, func(a *OperationAccount) {
		holdOK(t, "open zero hold", a.withHold(func(h *operationHold) error {
			holdOK(t, "zero grow", h.grow(0))
			return a.PrecheckV1(400000000)
		}))
		dup := *a
		wantReservationSentinel(t, "shared duplicate", dup.PrecheckV1(400000000), errOperationReservationInput, textReservationInput)
		if reservationLive(owner) != 400000000 || accountHeld(a) != 0 {
			t.Fatal("zero hold or duplicate released gross funding")
		}
	})
	if reservationLive(owner) != 0 {
		t.Fatal("empty account close retained gross funding")
	}
}

func precheckCapacityV1(t *testing.T) {
	for _, limit := range []uint64{0, 805306367, 805306368, 18446744073709551615} {
		owner := reservationOwner(t, limit)
		accountRun(t, "capacity", owner, TreeOperation, func(a *OperationAccount) {
			for _, bytes := range []uint64{402653185, 18446744073709551615} {
				wantReservationSentinel(t, "ceiling", a.PrecheckV1(bytes), errOperationReservationCapacity, textReservationCapacity)
				if reservationLive(owner) != 0 || a.shared.gross != 0 || a.shared.everPositive {
					t.Fatal("capacity refusal changed state")
				}
			}
			before := precheckSnapshotV1(a)
			err := a.PrecheckV1(402653184)
			if limit < 805306368 {
				wantReservationSentinel(t, "R floor", err, errOperationReservationCapacity, textReservationCapacity)
				if after := precheckSnapshotV1(a); after != before {
					t.Fatalf("R-floor refusal changed %+v to %+v", before, after)
				}
				return
			}
			holdOK(t, "fresh retry after capacity", err)
		})
		if reservationLive(owner) != 0 {
			t.Fatal("capacity test leaked gross amount")
		}
	}
	for _, free := range []uint64{399999999, 400000000} {
		t.Run(fmt.Sprint(free), func(t *testing.T) {
			owner := reservationFilled(t, free)
			accountRun(t, "aggregate", owner, TreeOperation, func(a *OperationAccount) {
				err := a.PrecheckV1(400000000)
				if free == 399999999 {
					wantReservationSentinel(t, "T-1", err, errOperationReservationCapacity, textReservationCapacity)
					if reservationLive(owner) != 405306369 || a.shared.everPositive || accountHeld(a) != 0 {
						t.Fatal("T-1 refusal consumed admission")
					}
					err = a.PrecheckV1(399999999)
				}
				holdOK(t, "exact fresh admission", err)
				if reservationLive(owner) != 805306368 {
					t.Fatal("gross amount not charged exactly once")
				}
			})
			if reservationLive(owner) != 805306368-free {
				t.Fatal("gross release changed competing reservations")
			}
		})
	}
}

func precheckSubclaimsV1(t *testing.T) {
	owner := reservationFilled(t, 400000000)
	accountRun(t, "subclaims", owner, TreeOperation, func(a *OperationAccount) {
		holdOK(t, "precheck", a.PrecheckV1(400000000))
		dup := *a
		holdOK(t, "full subclaim despite full aggregate", dup.WithReservation(400000000, func() error {
			if reservationLive(owner) != 805306368 || accountHeld(a) != 400000000 {
				t.Fatal("subclaim recharged aggregate")
			}
			accountMustRefuse(t, "subclaim ceiling", a, 1)
			return nil
		}))
		holdOK(t, "phase subclaim", a.WithPhaseReservationV1(31, 7, func(reduce func() error) error {
			if accountHeld(a) != 31 {
				t.Fatal("phase did not hold initial bytes")
			}
			holdOK(t, "phase reduce", reduce())
			holdOK(t, "phase idempotence", reduce())
			if accountHeld(a) != 7 || reservationLive(owner) != 805306368 {
				t.Fatal("phase released gross amount")
			}
			return nil
		}))
		h1, d1 := startResizableHold(t, a, 11)
		h2, d2 := startResizableHold(t, &dup, 13)
		d1()
		holdOK(t, "non-LIFO grow", h2.grow(399999987))
		holdRefuse(t, "one over subclaim", h2, func() error { return h2.grow(1) }, errOperationReservationCapacity, textReservationCapacity)
		if accountHeld(a) != 400000000 || reservationLive(owner) != 805306368 || h1.amount != 0 {
			t.Fatal("non-LIFO ownership")
		}
		d2()
		reservationMustRefuse(t, "gross survives subclaim retirement", owner, 1)
	})
	if reservationLive(owner) != 405306368 {
		t.Fatal("close did not return gross amount")
	}
}

func precheckRetainedV1(t *testing.T) {
	owner := reservationFilled(t, 400000000)
	var a *OperationAccount
	var h1, h2 *operationHold
	var d0, d1, d2 func()
	accountRun(t, "retained close", owner, TreeOperation, func(open *OperationAccount) {
		a = open
		holdOK(t, "precheck", a.PrecheckV1(400000000))
		_, d0 = startResizableHold(t, a, 0)
		h1, d1 = startResizableHold(t, a, 11)
		h2, d2 = startResizableHold(t, a, 13)
	})
	for _, admit := range []func() error{
		func() error { return a.PrecheckV1(1) },
		func() error { return a.WithReservation(0, func() error { t.Fatal("closed callback"); return nil }) },
		func() error { return h1.grow(0) },
	} {
		wantReservationSentinel(t, "closed admission", admit(), errOperationReservationInput, textReservationInput)
	}
	reservationMustRefuse(t, "closed retained gross", owner, 1)
	holdOK(t, "closed shrink", h2.shrink(13))
	d2()
	reservationMustRefuse(t, "last claim keeps gross", owner, 1)
	d1()
	d1()
	if reservationLive(owner) != 405306368 || accountHeld(a) != 0 {
		t.Fatal("last release did not retire gross exactly once")
	}
	d0()
	if reservationLive(owner) != 405306368 {
		t.Fatal("retained zero hold retired gross twice")
	}
	accountRun(t, "next operation", owner, TreeOperation, func(next *OperationAccount) { holdOK(t, "fresh T", next.PrecheckV1(400000000)) })
}

func precheckRetainedTokenV1(t *testing.T) {
	owner := reservationFilled(t, 400000000)
	var token operationReservationToken
	var a *OperationAccount
	accountRun(t, "retained token", owner, TreeOperation, func(open *OperationAccount) {
		a = open
		holdOK(t, "precheck", a.PrecheckV1(400000000))
		var err error
		token, err = a.shared.origin.reserve(a.shared, 17)
		holdOK(t, "token", err)
	})
	if state := precheckSnapshotV1(a); state != (precheckStateV1{live: 805306368, held: 17, gross: 400000000, positive: true, closed: true}) {
		t.Fatalf("closed token state %+v", state)
	}
	reservationMustRefuse(t, "retained token keeps T", owner, 1)
	if !a.shared.origin.release(token) || a.shared.origin.release(token) {
		t.Fatal("retained token release identity")
	}
	if state := precheckSnapshotV1(a); state != (precheckStateV1{live: 405306368, positive: true, closed: true}) {
		t.Fatalf("last token retirement %+v", state)
	}
	accountRun(t, "after last token", owner, TreeOperation, func(next *OperationAccount) { holdOK(t, "next T", next.PrecheckV1(400000000)) })
}

func precheckRetainedShrinkV1(t *testing.T) {
	owner := reservationFilled(t, 400000000)
	var a *OperationAccount
	var h *operationHold
	var finish func()
	accountRun(t, "retained shrink", owner, TreeOperation, func(open *OperationAccount) {
		a = open
		holdOK(t, "precheck", a.PrecheckV1(400000000))
		h, finish = startResizableHold(t, a, 23)
	})
	reservationMustRefuse(t, "retained shrink keeps T", owner, 1)
	holdOK(t, "last shrink", h.shrink(23))
	if state := precheckSnapshotV1(a); state != (precheckStateV1{live: 405306368, positive: true, closed: true}) {
		t.Fatalf("last shrink retirement %+v", state)
	}
	accountRun(t, "before zero frame ends", owner, TreeOperation, func(next *OperationAccount) { holdOK(t, "next T", next.PrecheckV1(400000000)) })
	finish()
	if reservationLive(owner) != 405306368 {
		t.Fatal("zero frame release retired gross twice")
	}
}

func precheckConcurrentV1(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	var saved *OperationAccount
	var finish func()
	accountRun(t, "concurrent", owner, TreeOperation, func(a *OperationAccount) {
		saved = a
		dup := *a
		start, results := make(chan struct{}), make(chan error, 2)
		for _, handle := range []*OperationAccount{a, &dup} {
			go func() { <-start; results <- handle.PrecheckV1(400000000) }()
		}
		close(start)
		first, second := <-results, <-results
		if first != nil {
			first, second = second, first
		}
		if first != nil || any(second) != any(errOperationReservationInput) || reservationLive(owner) != 400000000 {
			t.Fatal("concurrent duplicate", first, second)
		}
		_, finish = startResizableHold(t, a, 19)
		go finish()
	})
	finish()
	if reservationLive(owner) != 0 || accountHeld(saved) != 0 {
		t.Fatal("concurrent close/release leaked or double-retired gross")
	}
	accountRun(t, "after concurrent close", owner, TreeOperation, func(a *OperationAccount) { holdOK(t, "next admission", a.PrecheckV1(400000000)) })
}

func precheckExitsV1(t *testing.T) {
	for _, mode := range []string{"nil", "error", "panic", "Goexit"} {
		t.Run(mode, func(t *testing.T) {
			owner := reservationOwner(t, 805306368)
			primary := errors.New("prechecked application cause")
			done := make(chan any, 1)
			go func() {
				defer func() { done <- recover() }()
				err := owner.WithOperation(TreeOperation, func(a *OperationAccount) error {
					if err := a.PrecheckV1(400000000); err != nil {
						return err
					}
					return a.WithReservation(7, func() error {
						switch mode {
						case "panic":
							panic(primary)
						case "Goexit":
							runtime.Goexit()
						case "error":
							return primary
						}
						return nil
					})
				})
				if mode == "error" && any(err) != any(primary) || mode == "nil" && err != nil {
					t.Errorf("application identity %v", err)
				}
			}()
			got := <-done
			if mode == "panic" && any(got) != any(primary) || mode != "panic" && got != nil || reservationLive(owner) != 0 {
				t.Fatal("prechecked unwind", mode, got, reservationLive(owner))
			}
			accountRun(t, "next after unwind", owner, TreeOperation, func(a *OperationAccount) { holdOK(t, "next T", a.PrecheckV1(400000000)) })
		})
	}
}

// accountState reads the held sum and closed flag of a under its origin's mutex.
func accountState(a *OperationAccount) (held uint64, closed bool) {
	a.shared.origin.mu.Lock()
	defer a.shared.origin.mu.Unlock()
	return a.shared.held, a.shared.closed
}

// accountCharge charges bytes on a, running inner while held, and reports admission; a refusal must be the
// capacity singleton with no callback and no held or live change.
func accountCharge(t *testing.T, label string, a *OperationAccount, bytes uint64, inner func()) bool {
	t.Helper()
	held, live, calls := accountHeld(a), reservationLive(&OperationReservationOwner{a.shared.origin}), 0
	err := a.WithReservation(bytes, func() error { calls++; inner(); return nil })
	if err == nil {
		if after := reservationLive(&OperationReservationOwner{a.shared.origin}); calls != 1 || accountHeld(a) != held || after != live {
			t.Fatalf("%s: admitted bytes %d calls=%d held=%d (want %d) live=%d (want %d)", label, bytes, calls, accountHeld(a), held, after, live)
		}
		return true
	}
	wantReservationSentinel(t, label, err, errOperationReservationCapacity, textReservationCapacity)
	if after := reservationLive(&OperationReservationOwner{a.shared.origin}); calls != 0 || accountHeld(a) != held || after != live {
		t.Fatalf("%s: refused bytes %d calls=%d held=%d (want %d) live=%d (want %d)", label, bytes, calls, accountHeld(a), held, after, live)
	}
	return false
}

func accountMustAdmit(t *testing.T, label string, a *OperationAccount, bytes uint64, inner func()) {
	t.Helper()
	if !accountCharge(t, label, a, bytes, inner) {
		t.Fatalf("%s: account bytes %d refused", label, bytes)
	}
}

func accountMustRefuse(t *testing.T, label string, a *OperationAccount, bytes uint64) {
	t.Helper()
	if accountCharge(t, label, a, bytes, func() {}) {
		t.Fatalf("%s: account bytes %d admitted", label, bytes)
	}
}

// reservationInput requires, in its own subtest named label, the input refusal from call, with *calls (the run
// count of the callback call passes, if any) still 0 and no live change on owner; a panic from call fails that
// subtest at this row.
func reservationInput(t *testing.T, label string, owner *OperationReservationOwner, calls *int, call func(t *testing.T) error) {
	t.Helper()
	t.Run(label, func(t *testing.T) {
		before := reservationLive(owner)
		var got error
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s: call panicked: %v", label, r)
				}
			}()
			got = call(t)
		}()
		wantReservationSentinel(t, label, got, errOperationReservationInput, textReservationInput)
		if after := reservationLive(owner); *calls != 0 || after != before {
			t.Fatalf("%s: input refusal ran callback %d times, changed live %d to %d", label, *calls, before, after)
		}
	})
}

// accountInput requires, in its own subtest named label, the input refusal from a charge on a, with no callback
// run and no live change on owner, which must be a's origin when a was opened, and, when a has shared state, no
// change of its held sum or closed flag across the call; a panic from the call fails that subtest at this row.
func accountInput(t *testing.T, label string, owner *OperationReservationOwner, a *OperationAccount, bytes uint64, withCallback bool) {
	t.Helper()
	calls := 0
	var callback func() error
	if withCallback {
		callback = func() error { calls++; return nil }
	}
	reservationInput(t, label, owner, &calls, func(t *testing.T) error {
		if a == nil || a.shared == nil {
			return a.WithReservation(bytes, callback)
		}
		if a.shared.origin != owner.shared {
			t.Fatalf("%s: owner is not the account's origin", label)
		}
		held, closed := accountState(a)
		err := a.WithReservation(bytes, callback)
		if afterHeld, afterClosed := accountState(a); afterHeld != held || afterClosed != closed {
			t.Fatalf("%s: input refusal changed held %d to %d, closed %v to %v", label, held, afterHeld, closed, afterClosed)
		}
		return err
	})
}

// TestOperationReservationInputBelowFloor pins R4 input refusals on owners of limit 0 and 805306367. On the legacy
// charge and on an open account's charge, a nil callback returns the input refusal ahead of the below-R_MIN capacity
// refusal those charges would otherwise return. WithOperation performs no capacity check, so its rows (a nil
// callback, and a kind outside {1, 2}) pin only that a below-floor owner still answers them with the input refusal
// and no capacity refusal comes first. No row runs a callback, changes the owner's live counter or, on an account,
// changes its held sum or closed flag.
func TestOperationReservationInputBelowFloor(t *testing.T) {
	none := 0
	for _, limit := range []uint64{0, 805306367} {
		owner := reservationOwner(t, limit)
		prefix := fmt.Sprintf("R4 below floor %d", limit)
		for _, bytes := range []uint64{0, 1} {
			reservationInput(t, fmt.Sprintf("%s legacy nil callback bytes %d", prefix, bytes), owner, &none, func(*testing.T) error {
				return owner.WithReservation(bytes, nil)
			})
		}
		for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
			reservationInput(t, fmt.Sprintf("%s WithOperation nil callback kind %d", prefix, kind), owner, &none, func(*testing.T) error {
				return owner.WithOperation(kind, nil)
			})
			accountRun(t, prefix, owner, kind, func(a *OperationAccount) {
				for _, bytes := range []uint64{0, 1} {
					accountInput(t, fmt.Sprintf("%s account nil callback kind %d bytes %d", prefix, kind, bytes), owner, a, bytes, false)
				}
			})
		}
		for _, kind := range []OperationKind{0, 3, 255} {
			calls := 0
			reservationInput(t, fmt.Sprintf("%s WithOperation kind %d", prefix, kind), owner, &calls, func(*testing.T) error {
				return owner.WithOperation(kind, func(*OperationAccount) error { calls++; return nil })
			})
		}
	}
}

func TestOperationReservationFloor(t *testing.T) {
	sentinel := errors.New("A7 sentinel")
	for _, limit := range []uint64{0, 805306367} {
		owner := reservationOwner(t, limit)
		t.Run(fmt.Sprintf("R1 below R_MIN %d", limit), func(t *testing.T) {
			for range 100 {
				for _, bytes := range []uint64{0, 1} {
					reservationMustRefuse(t, "R1 legacy", owner, bytes)
					for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
						accountRun(t, "R1 account", owner, kind, func(a *OperationAccount) { accountMustRefuse(t, "R1 account", a, bytes) })
					}
				}
			}
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					if err := owner.WithReservation(1, func() error { return nil }); err != errOperationReservationCapacity { //nolint:errorlint // Exact sentinel identity is the contract.
						t.Errorf("R1 concurrent: %v", err)
					}
				})
			}
			wg.Wait()
			if live := reservationLive(owner); live != 0 {
				t.Fatalf("R1 live=%d", live)
			}
		})
		t.Run(fmt.Sprintf("A7 WithOperation is not a capacity check %d", limit), func(t *testing.T) {
			for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
				for _, want := range []error{nil, sentinel} {
					calls := 0
					got := owner.WithOperation(kind, func(a *OperationAccount) error {
						calls++
						accountMustRefuse(t, "A7 inner charge", a, 0)
						return want
					})
					if got != want || calls != 1 { //nolint:errorlint // Exact callback error identity is the contract.
						t.Fatalf("A7 kind %d: err=%v calls=%d", kind, got, calls)
					}
				}
			}
		})
	}
}

func TestOperationReservationCeilings(t *testing.T) {
	t.Run("A2 lane ceiling", func(t *testing.T) {
		owner := reservationOwner(t, specRMin)
		accountRun(t, "A2", owner, LaneOperation, func(a *OperationAccount) {
			accountMustAdmit(t, "A2 single", a, specLaneMax, func() {})
			accountMustAdmit(t, "A2 nested zero", a, specLaneMax, func() { accountMustAdmit(t, "A2 nested zero", a, 0, func() {}) })
		})
		reservationMustAdmit(t, "A2 legacy", owner, specLaneMax)
		if live := reservationLive(owner); live != 0 {
			t.Fatalf("A2 live=%d", live)
		}
	})
	t.Run("A3 tree ceiling", func(t *testing.T) {
		owner := reservationOwner(t, specRMin)
		accountRun(t, "A3", owner, TreeOperation, func(a *OperationAccount) {
			accountMustAdmit(t, "A3 single", a, specTreeLaneMax, func() {})
			accountMustAdmit(t, "A3 nested", a, 200000000, func() {
				accountMustAdmit(t, "A3 nested sum", a, 202653184, func() {
					if held := accountHeld(a); held != 402653184 {
						t.Fatalf("A3 held=%d", held)
					}
				})
				accountMustAdmit(t, "A3 reuse after inner release", a, 202653184, func() {})
				accountMustRefuse(t, "A3 no reset while held", a, 202653185)
			})
		})
	})
	for _, limit := range []uint64{805306368, 18446744073709551615} {
		t.Run(fmt.Sprintf("R2 ceiling plus one %d", limit), func(t *testing.T) {
			owner := reservationOwner(t, limit)
			for _, bytes := range []uint64{154611184, 18446744073709551615} {
				reservationMustRefuse(t, "R2 legacy", owner, bytes)
				accountRun(t, "R2 lane", owner, LaneOperation, func(a *OperationAccount) { accountMustRefuse(t, "R2 lane", a, bytes) })
			}
			for _, bytes := range []uint64{402653185, 18446744073709551615} {
				accountRun(t, "R2 tree", owner, TreeOperation, func(a *OperationAccount) { accountMustRefuse(t, "R2 tree", a, bytes) })
			}
			nested := func(kind OperationKind, outer, inner uint64) {
				t.Run(fmt.Sprintf("R2 nested kind %d %d then %d", kind, outer, inner), func(t *testing.T) {
					accountRun(t, "R2 nested", owner, kind, func(a *OperationAccount) {
						accountMustAdmit(t, "R2 nested outer", a, outer, func() { accountMustRefuse(t, "R2 nested inner", a, inner) })
					})
				})
			}
			nested(LaneOperation, 154611183, 1)
			nested(TreeOperation, 300000000, 200000000)
			if live := reservationLive(owner); live != 0 {
				t.Fatalf("R2 outer not released once: live=%d", live)
			}
		})
	}
}

// accountHold charges bytes on a from a new goroutine and returns once admitted; closing the returned channel
// releases it and done reports its return.
func accountHold(t *testing.T, a *OperationAccount, bytes uint64) (release chan struct{}, done chan error) {
	t.Helper()
	release, done, entered := make(chan struct{}), make(chan error, 1), make(chan struct{})
	go func() { done <- a.WithReservation(bytes, func() error { close(entered); <-release; return nil }) }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("hold %d refused: %v", bytes, err)
	}
	return release, done
}

// operationChargeHold opens kind on owner in a new goroutine and charges bytes on it until release is closed; done
// reports WithOperation's return.
func operationChargeHold(t *testing.T, owner *OperationReservationOwner, kind OperationKind, bytes uint64) (release chan struct{}, done chan error) {
	t.Helper()
	release, done, entered := make(chan struct{}), make(chan error, 1), make(chan struct{})
	go func() {
		done <- owner.WithOperation(kind, func(a *OperationAccount) error {
			return a.WithReservation(bytes, func() error { close(entered); <-release; return nil })
		})
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("operation hold %d refused: %v", bytes, err)
	}
	return release, done
}

func TestOperationReservationAggregate(t *testing.T) {
	owner := reservationOwner(t, specRMin)
	dup := *owner
	r1, d1 := operationChargeHold(t, owner, TreeOperation, 402653184)
	r2, d2 := operationChargeHold(t, &dup, TreeOperation, 402653184)
	if live := reservationLive(owner); live != 805306368 {
		t.Fatalf("A4 live=%d", live)
	}
	reservationMustRefuse(t, "A4 legacy third", owner, 1)
	reservationMustRefuse(t, "A4 copy third", &dup, 1)
	accountRun(t, "A4 lane third", owner, LaneOperation, func(a *OperationAccount) { accountMustRefuse(t, "A4 lane third", a, 1) })
	close(r1)
	if err := <-d1; err != nil {
		t.Fatalf("A4 first: %v", err)
	}
	reservationMustAdmit(t, "A4 after release", owner, 1)
	close(r2)
	if err := <-d2; err != nil {
		t.Fatalf("A4 second: %v", err)
	}
}

func TestOperationAccountErrorIdentity(t *testing.T) {
	owner := reservationOwner(t, specRMin)
	sentinel := &struct{ error }{errors.New("A5 sentinel")}
	for _, want := range []error{nil, sentinel} {
		var inner error
		got := owner.WithOperation(TreeOperation, func(a *OperationAccount) error {
			inner = a.WithReservation(1, func() error { return want })
			return inner
		})
		if got != want || inner != want || !errors.Is(got, want) { //nolint:errorlint // Exact callback error identity is the contract.
			t.Fatalf("A5: got=%v inner=%v want=%v", got, inner, want)
		}
	}
}

func TestOperationAccountInput(t *testing.T) {
	owner := reservationOwner(t, specRMin)
	// run requires the input refusal from WithOperation on o, with no callback run and no live change on owner.
	run := func(label string, o *OperationReservationOwner, kind OperationKind, withCallback bool) {
		calls := 0
		callback := func(*OperationAccount) error { calls++; return nil }
		if !withCallback {
			callback = nil
		}
		reservationInput(t, label, owner, &calls, func(*testing.T) error { return o.WithOperation(kind, callback) })
	}
	for _, kind := range []OperationKind{0, 3, 255} {
		run(fmt.Sprintf("R4 kind %d", kind), owner, kind, true)
	}
	run("R4 nil owner", nil, TreeOperation, true)
	run("R4 zero-value owner", &OperationReservationOwner{}, TreeOperation, true)
	run("R4 zero-value owner below floor irrelevant", &OperationReservationOwner{}, LaneOperation, true)
	run("R4 WithOperation nil callback", owner, TreeOperation, false)
	var retained *OperationAccount
	accountRun(t, "R4 retain", owner, TreeOperation, func(a *OperationAccount) {
		retained = a
		accountInput(t, "R4 nil callback", owner, a, 1, false)
		accountInput(t, "R4 nil callback over ceiling", owner, a, 402653185, false)
	})
	accountInput(t, "R4 nil account", owner, (*OperationAccount)(nil), 1, true)
	accountInput(t, "R4 zero-value account", owner, new(OperationAccount), 0, true)
	accountInput(t, "R4 closed account", owner, retained, 1, true)
	accountInput(t, "R4 closed account over ceiling", owner, retained, 18446744073709551615, true)
	if held := accountHeld(retained); held != 0 {
		t.Fatalf("R4 closed held=%d", held)
	}
	for _, limit := range []uint64{0, 805306367} {
		label, below := fmt.Sprintf("R4 closed account below floor %d", limit), reservationOwner(t, limit)
		var closed *OperationAccount
		accountRun(t, label, below, TreeOperation, func(a *OperationAccount) { closed = a })
		for _, bytes := range []uint64{0, 1} {
			accountInput(t, fmt.Sprintf("%s bytes %d", label, bytes), below, closed, bytes, true)
		}
		if held := accountHeld(closed); held != 0 {
			t.Fatalf("%s: held=%d", label, held)
		}
	}
}

// accountReleaseOrder holds two charges on one open tree account, probes one more byte, then releases them in order.
func accountReleaseOrder(t *testing.T, label string, reverse bool) {
	owner := reservationOwner(t, specRMin)
	accountRun(t, label, owner, TreeOperation, func(a *OperationAccount) {
		r1, d1 := accountHold(t, a, 200000000)
		r2, d2 := accountHold(t, a, 202653184)
		if held, live := accountHeld(a), reservationLive(owner); held != 402653184 || live != 402653184 {
			t.Fatalf("%s: held=%d live=%d", label, held, live)
		}
		accountMustRefuse(t, label, a, 1)
		first, second := [2]chan struct{}{r1, r2}, [2]chan error{d1, d2}
		if reverse {
			first, second = [2]chan struct{}{r2, r1}, [2]chan error{d2, d1}
		}
		for i := range 2 {
			close(first[i])
			if err := <-second[i]; err != nil {
				t.Fatalf("%s: release %d: %v", label, i, err)
			}
		}
		if held, live := accountHeld(a), reservationLive(owner); held != 0 || live != 0 {
			t.Fatalf("%s: final held=%d live=%d", label, held, live)
		}
	})
}

func TestOperationAccountShared(t *testing.T) {
	accountReleaseOrder(t, "A8 opposite order", true)
	accountReleaseOrder(t, "A8 admission order", false)
}

func TestOperationReservationLaneConcurrency(t *testing.T) {
	owner := reservationOwner(t, specRMin)
	release, results := make(chan struct{}), make(chan error, 24)
	unhold := sync.OnceFunc(func() { close(release) })
	defer unhold()
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			results <- owner.WithOperation(LaneOperation, func(a *OperationAccount) error {
				return a.WithReservation(specLaneMax, func() error { results <- nil; <-release; return nil })
			})
		})
	}
	admitted := 0
	for range 12 {
		if err := <-results; err == nil {
			admitted++
		} else {
			wantReservationSentinel(t, "H1 refusal", err, errOperationReservationCapacity, textReservationCapacity)
		}
	}
	if live := reservationLive(owner); admitted != 5 || live != 773055915 {
		t.Fatalf("H1: admitted=%d live=%d", admitted, live)
	}
	unhold()
	wg.Wait()
	for range 5 {
		if err := <-results; err != nil {
			t.Fatalf("H1 admitted result: %v", err)
		}
	}
	if live := reservationLive(owner); live != 0 {
		t.Fatalf("H1 final live=%d", live)
	}
}

// accountExit is one way a callback leaves its frame and what the goroutine that ran it then observes.
type accountExit struct {
	name      string
	exit      func()
	recovered any
	returned  bool
}

// accountExits lists return, a panic with value, and runtime.Goexit.
func accountExits(value any) []accountExit {
	return []accountExit{{"return", func() {}, nil, true}, {"panic", func() { panic(value) }, value, false}, {"Goexit", runtime.Goexit, nil, false}}
}

// operationOutcome is what one operationExit run observed: the account its callback received, the recovered panic
// value, whether WithOperation returned, the callback run count and WithOperation's error.
type operationOutcome struct {
	account   *OperationAccount
	recovered any
	returned  bool
	calls     int
	err       error
}

// operationExit runs WithOperation(kind) on owner in a new goroutine with body as its callback.
func operationExit(owner *OperationReservationOwner, kind OperationKind, body func(*OperationAccount)) (o operationOutcome) {
	var wg sync.WaitGroup
	wg.Go(func() {
		defer func() { o.recovered = recover() }()
		o.err = owner.WithOperation(kind, func(a *OperationAccount) error { o.account, o.calls = a, o.calls+1; body(a); return nil })
		o.returned = true
	})
	wg.Wait()
	return o
}

// operationMustExit requires that o ran its callback once and left as e describes, with a nil WithOperation error.
func operationMustExit(t *testing.T, label string, o operationOutcome, e accountExit) {
	t.Helper()
	if o.recovered != e.recovered || o.returned != e.returned || o.calls != 1 || o.err != nil {
		t.Fatalf("%s: recovered=%v returned=%v calls=%d err=%v", label, o.recovered, o.returned, o.calls, o.err)
	}
}

// TestOperationAccountExit leaves a nested charge by return, panic and Goexit on both kinds (A2, H2, Close): each
// callback runs once, both charges release exactly once, and the account is closed afterwards.
func TestOperationAccountExit(t *testing.T) {
	value := &struct{ id int }{2}
	for _, c := range []struct {
		kind         OperationKind
		outer, inner uint64
	}{{LaneOperation, 100000000, 54611183}, {TreeOperation, 300000000, 100000000}} {
		for _, e := range accountExits(value) {
			label := fmt.Sprintf("H2 kind %d %s", c.kind, e.name)
			t.Run(label, func(t *testing.T) {
				owner, calls := reservationOwner(t, specRMin), [2]int{}
				o := operationExit(owner, c.kind, func(a *OperationAccount) {
					_ = a.WithReservation(c.outer, func() error {
						calls[0]++
						return a.WithReservation(c.inner, func() error { calls[1]++; e.exit(); return nil })
					})
				})
				operationMustExit(t, label, o, e)
				if calls != [2]int{1, 1} {
					t.Fatalf("%s: charge callbacks ran %v times", label, calls)
				}
				accountMustHold(t, label, owner, o.account, 0)
				accountInput(t, label+" closed", owner, o.account, 1, true)
				reservationNested(t, label+" restored", owner, []uint64{specLaneMax, specLaneMax, specLaneMax, specLaneMax, specLaneMax}, func() {})
			})
		}
	}
}

// accountMustHold requires owner live and the held sum of a to both equal want.
func accountMustHold(t *testing.T, label string, owner *OperationReservationOwner, a *OperationAccount, want uint64) {
	t.Helper()
	if live, held := reservationLive(owner), accountHeld(a); live != want || held != want {
		t.Fatalf("%s: live=%d held=%d, want %d", label, live, held, want)
	}
}

// accountOutlived leaves a TreeOperation callback by e while a goroutine it started holds 100000000 bytes (H4).
func accountOutlived(t *testing.T, label string, e accountExit) {
	owner := reservationOwner(t, specRMin)
	release, done, entered := make(chan struct{}), make(chan error, 1), make(chan struct{})
	o := operationExit(owner, TreeOperation, func(a *OperationAccount) {
		go func() { done <- a.WithReservation(100000000, func() error { close(entered); <-release; return nil }) }()
		select {
		case <-entered:
		case err := <-done:
			done <- err
		}
		e.exit()
	})
	operationMustExit(t, label, o, e)
	retained := o.account
	accountInput(t, label+" closed charge", owner, retained, 1, true)
	accountMustHold(t, label+" held after close", owner, retained, 100000000)
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("%s held charge: %v", label, err)
	}
	accountMustHold(t, label+" released once", owner, retained, 0)
	r1, d1 := operationChargeHold(t, owner, TreeOperation, 402653184)
	r2, d2 := operationChargeHold(t, owner, TreeOperation, 402653184)
	close(r1)
	close(r2)
	if err1, err2 := <-d1, <-d2; err1 != nil || err2 != nil || reservationLive(owner) != 0 {
		t.Fatalf("%s pair: %v %v live=%d", label, err1, err2, reservationLive(owner))
	}
}

func TestOperationAccountOutlived(t *testing.T) {
	for _, e := range accountExits("H4 value") {
		t.Run("H4 "+e.name, func(t *testing.T) { accountOutlived(t, "H4 "+e.name, e) })
	}
}

func BenchmarkOperationReservationOwnerWithReservation(b *testing.B) {
	owner, _ := NewOperationReservationOwner(805306368)
	callback := func() error { return nil }
	b.ReportAllocs()
	for b.Loop() {
		_ = owner.WithReservation(154611151, callback)
	}
}

func BenchmarkOperationAccountWithReservation(b *testing.B) {
	owner, _ := NewOperationReservationOwner(805306368)
	callback := func() error { return nil }
	b.ReportAllocs()
	_ = owner.WithOperation(TreeOperation, func(a *OperationAccount) error {
		for b.Loop() {
			_ = a.WithReservation(402653184, callback)
		}
		return nil
	})
}

// holdState takes one coherent snapshot of the three sums owned by a hold.
func holdState(h *operationHold) [3]uint64 {
	s := h.account.origin
	s.mu.Lock()
	defer s.mu.Unlock()
	return [3]uint64{h.amount, h.account.held, s.live}
}

func holdWant(t *testing.T, label string, h *operationHold, amount, held, live uint64) {
	t.Helper()
	if got := holdState(h); got != [3]uint64{amount, held, live} {
		t.Fatalf("%s: amount/held/live=%v want %v", label, got, [3]uint64{amount, held, live})
	}
}

func holdOK(t *testing.T, label string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}

// holdRefuse requires the exact singleton and an unchanged, independently captured state.
func holdRefuse(t *testing.T, label string, h *operationHold, call func() error, want error, text string) {
	t.Helper()
	before := holdState(h)
	wantReservationSentinel(t, label, call(), want, text)
	if after := holdState(h); after != before {
		t.Fatalf("%s: refusal changed amount/held/live %v to %v", label, before, after)
	}
}

// holdRun opens exactly one synchronous hold callback and requires success.
func holdRun(t *testing.T, a *OperationAccount, body func(*operationHold)) {
	t.Helper()
	calls := 0
	err := a.withHold(func(h *operationHold) error { calls++; body(h); return nil })
	if err != nil || calls != 1 {
		t.Fatalf("withHold: err=%v calls=%d", err, calls)
	}
}

func TestOperationHoldNonLIFO(t *testing.T) {
	for _, limit := range []uint64{805306368, 18446744073709551615} {
		t.Run(fmt.Sprintf("A9 limit %d", limit), func(t *testing.T) {
			owner := reservationOwner(t, limit)
			accountRun(t, "A9", owner, TreeOperation, func(a *OperationAccount) {
				var retained *operationHold
				holdRun(t, a, func(h *operationHold) {
					retained = h
					holdWant(t, "A9 initially zero", h, 0, 0, 0)
					holdOK(t, "A9 zero grow", h.grow(0))
					holdWant(t, "A9 zero grow unchanged", h, 0, 0, 0)
					holdOK(t, "A9 initial grow", h.grow(200000000))
					holdWant(t, "A9 initial charge", h, 200000000, 200000000, 200000000)
					calls := 0
					err := a.WithReservation(100000000, func() error {
						calls++
						holdOK(t, "A9 non-LIFO shrink", h.shrink(200000000))
						holdWant(t, "A9 nested remains", h, 0, 100000000, 100000000)
						holdOK(t, "A9 reuse released capacity", h.grow(302653184))
						holdWant(t, "A9 ceiling", h, 302653184, 402653184, 402653184)
						holdRefuse(t, "A9 ceiling plus one", h, func() error { return h.grow(1) }, errOperationReservationCapacity, textReservationCapacity)
						return nil
					})
					if err != nil || calls != 1 {
						t.Fatalf("A9 nested: err=%v calls=%d", err, calls)
					}
					holdWant(t, "A9 nested frame left", h, 302653184, 302653184, 302653184)
				})
				holdWant(t, "A9 remainder released once", retained, 0, 0, 0)
			})
		})
	}
}

func TestOperationHoldErrorIdentity(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	sentinel := &struct{ error }{errors.New("A10 callback")}
	accountRun(t, "A10", owner, TreeOperation, func(a *OperationAccount) {
		for _, want := range []error{nil, sentinel} {
			calls, stage := 0, 1
			var retained *operationHold
			got := a.withHold(func(h *operationHold) error {
				calls++
				if stage != 1 {
					t.Fatal("A10 callback was not synchronous")
				}
				retained, stage = h, 2
				holdOK(t, "A10 grow", h.grow(1))
				return want
			})
			if any(got) != any(want) || !errors.Is(got, want) || calls != 1 || stage != 2 {
				t.Fatalf("A10 got=%v want=%v calls=%d stage=%d", got, want, calls, stage)
			}
			holdWant(t, "A10 frame released", retained, 0, 0, 0)
		}
	})
}

// startResizableHold keeps a hold in a joined goroutine until finish, including on test failure.
func startResizableHold(t *testing.T, a *OperationAccount, bytes uint64) (*operationHold, func()) {
	t.Helper()
	entered, release, done := make(chan *operationHold), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- a.withHold(func(h *operationHold) error {
			if err := h.grow(bytes); err != nil {
				return err
			}
			entered <- h
			<-release
			return nil
		})
	}()
	var h *operationHold
	select {
	case h = <-entered:
	case err := <-done:
		t.Fatalf("hold did not enter: %v", err)
	}
	finish := sync.OnceFunc(func() {
		close(release)
		if err := <-done; err != nil {
			t.Errorf("hold frame: %v", err)
		}
	})
	t.Cleanup(finish)
	return h, finish
}

func TestOperationHoldSharedCeiling(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	accountRun(t, "A11", owner, TreeOperation, func(a *OperationAccount) {
		var second *operationHold
		var finish func()
		holdRun(t, a, func(first *operationHold) {
			holdOK(t, "A11 first grow", first.grow(200000000))
			second, finish = startResizableHold(t, a, 202653184)
			holdWant(t, "A11 first sum", first, 200000000, 402653184, 402653184)
			holdWant(t, "A11 second sum", second, 202653184, 402653184, 402653184)
			for _, h := range []*operationHold{first, second} {
				holdRefuse(t, "A11 combined ceiling", h, func() error { return h.grow(1) }, errOperationReservationCapacity, textReservationCapacity)
			}
		})
		holdWant(t, "A11 first frame left", second, 202653184, 202653184, 202653184)
		holdOK(t, "A11 reuse first capacity", second.grow(200000000))
		holdWant(t, "A11 second ceiling", second, 402653184, 402653184, 402653184)
		finish()
		holdWant(t, "A11 both frames left", second, 0, 0, 0)
	})
}

func TestOperationHoldAggregate(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	r1, d1 := operationChargeHold(t, owner, TreeOperation, 402653184)
	r3, d3 := operationChargeHold(t, owner, TreeOperation, 200000000)
	finishOne := sync.OnceFunc(func() { close(r1); holdOK(t, "A12 operation one", <-d1) })
	finishThree := sync.OnceFunc(func() { close(r3); holdOK(t, "A12 operation three", <-d3) })
	defer finishOne()
	defer finishThree()
	accountRun(t, "A12 operation two", owner, TreeOperation, func(a *OperationAccount) {
		holdRun(t, a, func(h *operationHold) {
			holdOK(t, "A12 aggregate exactly full", h.grow(202653184))
			holdWant(t, "A12 below ceiling full aggregate", h, 202653184, 202653184, 805306368)
			holdOK(t, "A12 zero shrink", h.shrink(0))
			holdWant(t, "A12 zero unchanged", h, 202653184, 202653184, 805306368)
			holdRefuse(t, "A12 aggregate only refusal", h, func() error { return h.grow(1) }, errOperationReservationCapacity, textReservationCapacity)
			finishOne()
			holdWant(t, "A12 operation one released", h, 202653184, 202653184, 402653184)
			holdOK(t, "A12 aggregate reuse", h.grow(1))
			holdWant(t, "A12 one more admitted", h, 202653185, 202653185, 402653185)
			finishThree()
		})
		accountMustHold(t, "A12 final", owner, a, 0)
	})
}

func holdOpenWant(t *testing.T, owner *OperationReservationOwner, a *OperationAccount, want bool) {
	t.Helper()
	live := reservationLive(owner)
	held, closed := uint64(0), false
	initialized := a != nil && a.shared != nil
	if initialized {
		held, closed = accountState(a)
	}
	if got := a.openV1(); got != want {
		t.Fatalf("A13 openV1=%v want %v", got, want)
	}
	if initialized {
		afterHeld, afterClosed := accountState(a)
		if afterHeld != held || afterClosed != closed {
			t.Fatal("A13 openV1 changed held or closed")
		}
	}
	if reservationLive(owner) != live {
		t.Fatal("A13 openV1 changed owner live")
	}
}

func TestOperationAccountOpenV1(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	holdOpenWant(t, owner, nil, false)
	holdOpenWant(t, owner, new(OperationAccount), false)
	for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
		var retained *OperationAccount
		accountRun(t, "A13", owner, kind, func(a *OperationAccount) {
			retained = a
			accountMustAdmit(t, "A13 charged predicate", a, 1, func() { holdOpenWant(t, owner, a, true) })
		})
		holdOpenWant(t, owner, retained, false)
	}
}

func TestOperationHoldRetained(t *testing.T) {
	for _, limit := range []uint64{0, 805306368} {
		owner := reservationOwner(t, limit)
		accountRun(t, "R6 retained", owner, TreeOperation, func(a *OperationAccount) {
			var retained *operationHold
			holdRun(t, a, func(h *operationHold) {
				retained = h
				if limit != 0 {
					holdOK(t, "R6 grow", h.grow(100000000))
					holdRefuse(t, "R6 oversized shrink", h, func() error { return h.shrink(100000001) }, errOperationReservationInput, textReservationInput)
					holdRefuse(t, "R6 maximum shrink", h, func() error { return h.shrink(18446744073709551615) }, errOperationReservationInput, textReservationInput)
					holdOK(t, "R6 release amount", h.shrink(100000000))
					holdWant(t, "R6 empty after shrink", h, 0, 0, 0)
					holdRefuse(t, "R6 duplicate shrink", h, func() error { return h.shrink(1) }, errOperationReservationInput, textReservationInput)
				}
			})
			for _, bytes := range []uint64{0, 1} {
				holdRefuse(t, "R6 closed grow input before capacity", retained, func() error { return retained.grow(bytes) }, errOperationReservationInput, textReservationInput)
				holdRefuse(t, "R6 closed shrink", retained, func() error { return retained.shrink(bytes) }, errOperationReservationInput, textReservationInput)
			}
			holdWant(t, "R6 final", retained, 0, 0, 0)
		})
	}
}

func TestOperationHoldBelowFloor(t *testing.T) {
	for _, limit := range []uint64{0, 805306367} {
		owner := reservationOwner(t, limit)
		for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
			accountRun(t, "R6 below floor", owner, kind, func(a *OperationAccount) {
				holdRun(t, a, func(h *operationHold) {
					for _, bytes := range []uint64{0, 1} {
						holdRefuse(t, "R6 grow capacity", h, func() error { return h.grow(bytes) }, errOperationReservationCapacity, textReservationCapacity)
					}
					holdWant(t, "R6 floor unchanged", h, 0, 0, 0)
				})
			})
		}
	}
}

func TestOperationHoldInput(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	var retained *OperationAccount
	accountRun(t, "R7", owner, TreeOperation, func(a *OperationAccount) {
		retained = a
		calls := 0
		reservationInput(t, "R7 nil callback", owner, &calls, func(*testing.T) error { return a.withHold(nil) })
		accountMustHold(t, "R7 nil callback unchanged", owner, a, 0)
	})
	for i, a := range []*OperationAccount{nil, new(OperationAccount), retained} {
		calls := 0
		reservationInput(t, fmt.Sprintf("R7 account %d", i), owner, &calls, func(*testing.T) error {
			return a.withHold(func(*operationHold) error { calls++; return nil })
		})
	}
	accountMustHold(t, "R7 closed unchanged", owner, retained, 0)
	for i, h := range []*operationHold{nil, new(operationHold)} {
		for _, bytes := range []uint64{0, 1} {
			calls := 0
			reservationInput(t, fmt.Sprintf("R7 hold %d grow %d", i, bytes), owner, &calls, func(*testing.T) error { return h.grow(bytes) })
			reservationInput(t, fmt.Sprintf("R7 hold %d shrink %d", i, bytes), owner, &calls, func(*testing.T) error { return h.shrink(bytes) })
		}
	}
}

func TestOperationHoldCeilings(t *testing.T) {
	for _, limit := range []uint64{805306368, 18446744073709551615} {
		owner := reservationOwner(t, limit)
		accountRun(t, "R8 tree", owner, TreeOperation, func(a *OperationAccount) {
			var retained *operationHold
			holdRun(t, a, func(h *operationHold) {
				retained = h
				holdRefuse(t, "R8 tree ceiling plus one", h, func() error { return h.grow(402653185) }, errOperationReservationCapacity, textReservationCapacity)
				holdRefuse(t, "R8 maximum u64 empty", h, func() error { return h.grow(18446744073709551615) }, errOperationReservationCapacity, textReservationCapacity)
				holdOK(t, "R8 partial tree", h.grow(300000000))
				holdRefuse(t, "R8 sum exceeds ceiling", h, func() error { return h.grow(102653185) }, errOperationReservationCapacity, textReservationCapacity)
				holdRefuse(t, "R8 maximum u64 charged", h, func() error { return h.grow(18446744073709551615) }, errOperationReservationCapacity, textReservationCapacity)
				holdWant(t, "R8 admitted amount preserved", h, 300000000, 300000000, 300000000)
			})
			holdWant(t, "R8 tree released once", retained, 0, 0, 0)
		})
		accountRun(t, "R8 lane", owner, LaneOperation, func(a *OperationAccount) {
			holdRun(t, a, func(h *operationHold) {
				holdRefuse(t, "R8 lane ceiling plus one", h, func() error { return h.grow(154611184) }, errOperationReservationCapacity, textReservationCapacity)
				holdOK(t, "R8 lane exact ceiling", h.grow(154611183))
				holdWant(t, "R8 lane ceiling admitted", h, 154611183, 154611183, 154611183)
			})
			accountMustHold(t, "R8 lane released once", owner, a, 0)
		})
	}
}

func TestOperationHoldInjectedLive(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	accountRun(t, "R9", owner, TreeOperation, func(a *OperationAccount) {
		holdRun(t, a, func(h *operationHold) {
			reservationInjectLive(owner, 805306369)
			defer reservationInjectLive(owner, 0)
			for _, bytes := range []uint64{0, 1} {
				holdRefuse(t, "R9 live above limit", h, func() error { return h.grow(bytes) }, errOperationReservationCapacity, textReservationCapacity)
			}
			holdWant(t, "R9 no subtraction wrap", h, 0, 0, 805306369)
		})
		accountMustHold(t, "R9 reset before frame exit", owner, a, 0)
	})
}

func TestOperationHoldExit(t *testing.T) {
	value := &struct{ id int }{5}
	for _, e := range accountExits(value) {
		t.Run("H5 "+e.name, func(t *testing.T) {
			owner := reservationOwner(t, 805306368)
			reservationNested(t, "H5 prior charge", owner, []uint64{1}, func() {
				var retained *operationHold
				var grown [3]uint64
				var growth error
				o := operationExit(owner, TreeOperation, func(a *OperationAccount) {
					_ = a.withHold(func(h *operationHold) error {
						retained = h
						if growth = h.grow(150000000); growth != nil {
							return growth
						}
						grown = holdState(h)
						e.exit()
						return nil
					})
				})
				operationMustExit(t, "H5 propagation", o, e)
				holdOK(t, "H5 charge before exit", growth)
				if grown != [3]uint64{150000000, 150000000, 150000001} {
					t.Fatalf("H5 charge before exit: %v", grown)
				}
				holdWant(t, "H5 restored prior value", retained, 0, 0, 1)
				holdRefuse(t, "H5 closed hold after exit", retained, func() error { return retained.shrink(0) }, errOperationReservationInput, textReservationInput)
				reservationMustAdmit(t, "H5 later owner charge", owner, 154611183)
			})
		})
	}
}

func TestOperationHoldConcurrent(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	accountRun(t, "H5 concurrent", owner, TreeOperation, func(a *OperationAccount) {
		accountMustAdmit(t, "H5 prior account charge", a, 1, func() {
			holdRun(t, a, func(h *operationHold) {
				results := make(chan error, 2)
				var wg sync.WaitGroup
				for range 2 {
					wg.Go(func() {
						for range 1000 {
							if err := h.grow(1000); err != nil {
								results <- err
								return
							}
							if err := h.shrink(1000); err != nil {
								results <- err
								return
							}
						}
						results <- nil
					})
				}
				wg.Wait()
				holdOK(t, "H5 worker one", <-results)
				holdOK(t, "H5 worker two", <-results)
				holdWant(t, "H5 balanced concurrent changes", h, 0, 1, 1)
			})
			accountMustHold(t, "H5 zero remainder frame", owner, a, 1)
		})
		accountMustHold(t, "H5 all frames left", owner, a, 0)
	})
}

func TestOperationHoldOutlived(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	var a *OperationAccount
	var h *operationHold
	var finish func()
	accountRun(t, "H6", owner, TreeOperation, func(account *OperationAccount) {
		a = account
		h, finish = startResizableHold(t, a, 100000000)
	})
	holdWant(t, "H6 account closure keeps hold", h, 100000000, 100000000, 100000000)
	calls := 0
	reservationInput(t, "H6 withHold after account close", owner, &calls, func(*testing.T) error {
		return a.withHold(func(*operationHold) error { calls++; return nil })
	})
	holdRefuse(t, "H6 grow after account close", h, func() error { return h.grow(1) }, errOperationReservationInput, textReservationInput)
	holdOK(t, "H6 shrink after account close", h.shrink(50000000))
	holdWant(t, "H6 partial release", h, 50000000, 50000000, 50000000)
	finish()
	holdWant(t, "H6 frame remainder released once", h, 0, 0, 0)
	r1, d1 := operationChargeHold(t, owner, TreeOperation, 402653184)
	r2, d2 := operationChargeHold(t, owner, TreeOperation, 402653184)
	if live := reservationLive(owner); live != 805306368 {
		t.Fatalf("H6 later pair live=%d", live)
	}
	close(r1)
	holdOK(t, "H6 later first", <-d1)
	close(r2)
	holdOK(t, "H6 later second", <-d2)
	accountMustHold(t, "H6 final", owner, a, 0)
}

func TestOperationGrowingReservationV1(t *testing.T) {
	t.Run("inputs", growingReservationInputs)
	t.Run("opening", growingReservationOpening)
	t.Run("direct", growingReservationDirect)
	t.Run("prepaid", growingReservationPrepaid)
	t.Run("outcomes", growingReservationOutcomes)
	t.Run("panic", growingReservationPanic)
}

func growingReservationInputs(t *testing.T) {
	owner := reservationOwner(t, 0)
	var closed *OperationAccount
	accountRun(t, "capture account", owner, TreeOperation, func(a *OperationAccount) { closed = a })
	for _, row := range []struct {
		name    string
		account *OperationAccount
	}{
		{"nil account", nil},
		{"zero account", &OperationAccount{}},
		{"closed account", closed},
	} {
		got := row.account.WithGrowingReservationV1(func(func(uint64) error) error {
			t.Fatalf("%s invoked callback", row.name)
			return nil
		})
		wantReservationSentinel(t, row.name, got, errOperationReservationInput, textReservationInput)
	}
	accountRun(t, "open account", owner, TreeOperation, func(a *OperationAccount) {
		defer func() {
			if value := recover(); value != nil {
				t.Fatalf("nil callback panicked: %v", value)
			}
		}()
		wantReservationSentinel(t, "nil callback", a.WithGrowingReservationV1(nil), errOperationReservationInput, textReservationInput)
	})
}

func growingReservationOpening(t *testing.T) {
	accountRun(t, "owner limit zero", reservationOwner(t, 0), TreeOperation, func(a *OperationAccount) {
		calls := 0
		err := a.WithGrowingReservationV1(func(grow func(uint64) error) error {
			calls++
			if grow == nil {
				t.Fatal("missing grow function")
			}
			return nil
		})
		if err != nil || calls != 1 {
			t.Fatalf("open growing reservation: err=%v calls=%d, want nil and one call", err, calls)
		}
	})
}

func growingReservationDirect(t *testing.T) {
	marker := errors.New("application error")
	accountRun(t, "direct account", reservationOwner(t, 805306368), TreeOperation, func(a *OperationAccount) {
		holdOK(t, "outer reservation of 7", a.WithReservation(7, func() error {
			var escaped func(uint64) error
			got := a.WithGrowingReservationV1(func(grow func(uint64) error) error {
				escaped = grow
				holdOK(t, "grow 402653174", grow(402653174))
				wantReservationSentinel(t, "grow 4", grow(4), errOperationReservationCapacity, textReservationCapacity)
				holdOK(t, "reserve 3 after refusal", a.WithReservation(3, func() error {
					growingReservationRefuse(t, "reserve 1 while temporary 3 is held", a, 1)
					return nil
				}))
				holdOK(t, "grow 3 after temporary reservation", grow(3))
				growingReservationRefuse(t, "reserve 1 after second growth", a, 1)
				return marker
			})
			wantReservationSentinel(t, "escaped grow 0", escaped(0), errOperationReservationInput, textReservationInput)
			wantReservationSentinel(t, "escaped grow 1", escaped(1), errOperationReservationInput, textReservationInput)
			holdOK(t, "reserve remaining 402653177", a.WithReservation(402653177, func() error {
				growingReservationRefuse(t, "reserve 1 while outer 7 is still held", a, 1)
				return nil
			}))
			if any(got) != any(marker) {
				t.Fatalf("application error: got %v, want original %v", got, marker)
			}
			return nil
		}))
	})
}

func growingReservationPrepaid(t *testing.T) {
	accountRun(t, "prepaid account", reservationOwner(t, 805306368), TreeOperation, func(a *OperationAccount) {
		holdOK(t, "prepay 100", a.PrecheckV1(100))
		err := a.WithGrowingReservationV1(func(grow func(uint64) error) error {
			holdOK(t, "prepaid grow 90", grow(90))
			wantReservationSentinel(t, "prepaid grow 11", grow(11), errOperationReservationCapacity, textReservationCapacity)
			return a.WithReservation(10, func() error {
				growingReservationRefuse(t, "prepaid reserve 1 while 10 is held", a, 1)
				return nil
			})
		})
		growingReservationRefuse(t, "prepaid reserve 101 after scope exit", a, 101)
		holdOK(t, "prepaid reserve 100 after scope exit", a.WithReservation(100, func() error { return nil }))
		holdOK(t, "prepaid callback", err)
	})
}

func growingReservationRefuse(t *testing.T, label string, a *OperationAccount, bytes uint64) {
	t.Helper()
	calls := 0
	got := a.WithReservation(bytes, func() error { calls++; return nil })
	if any(got) != any(errOperationReservationCapacity) || calls != 0 {
		t.Fatalf("%s: WithReservation(%d) err=%v calls=%d, want capacity refusal and zero calls", label, bytes, got, calls)
	}
}

func growingReservationOutcomes(t *testing.T) {
	var typedNil *struct{ error }
	for _, row := range []struct {
		name   string
		result func(error) error
	}{
		{"nil", func(error) error { return nil }},
		{"capacity", func(err error) error { return err }},
		{"wrapped capacity", func(err error) error { return fmt.Errorf("grow: %w", err) }},
		{"typed nil", func(error) error { return typedNil }},
	} {
		accountRun(t, row.name, reservationOwner(t, 0), TreeOperation, func(a *OperationAccount) {
			var want error
			calls := 0
			got := a.WithGrowingReservationV1(func(grow func(uint64) error) error {
				calls++
				err := grow(0)
				wantReservationSentinel(t, "grow 0 at owner limit zero", err, errOperationReservationCapacity, textReservationCapacity)
				want = row.result(err)
				return want
			})
			if any(got) != any(want) || calls != 1 {
				t.Fatalf("%s callback result: got %T %v, want original %T %v, calls=%d", row.name, got, got, want, want, calls)
			}
		})
	}
}

func growingReservationPanic(t *testing.T) {
	marker := new(int)
	accountRun(t, "panic on an open account", reservationOwner(t, 805306368), TreeOperation, func(a *OperationAccount) {
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_ = a.WithGrowingReservationV1(func(grow func(uint64) error) error {
				holdOK(t, "grow before panic", grow(1))
				panic(marker)
			})
		}()
		holdOK(t, "reserve full ceiling after panic", a.WithReservation(402653184, func() error { return nil }))
		if recovered != marker {
			t.Fatalf("recovered %v, want original panic %p", recovered, marker)
		}
	})
}

func TestOperationPhaseReservationV1(t *testing.T) {
	t.Run("admission", phaseAdmissionV1)
	t.Run("once-and-binding", phaseOnceV1)
	t.Run("aggregate", phaseAggregateV1)
	t.Run("callback-identities", phaseErrorsV1)
	t.Run("closed-account-open-hold", phaseOutlivedV1)
	t.Run("exits", phaseExitsV1)
}

// phaseAdmissionV1 distinguishes input order, full admission and both ceilings.
func phaseAdmissionV1(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	var closed *OperationAccount
	accountRun(t, "phase closed", owner, TreeOperation, func(a *OperationAccount) { closed = a })
	for _, a := range []*OperationAccount{nil, {}, closed} {
		calls := 0
		err := a.WithPhaseReservationV1(1, 0, func(func() error) error { calls++; return nil })
		if any(err) != any(errOperationReservationInput) || calls != 0 || reservationLive(owner) != 0 {
			t.Fatal("phase invalid account", err, calls)
		}
	}
	for _, kind := range []OperationKind{LaneOperation, TreeOperation} {
		accountRun(t, "phase admission", owner, kind, func(a *OperationAccount) {
			if any(a.WithPhaseReservationV1(0, 0, nil)) != any(errOperationReservationInput) {
				t.Fatal("nil callback")
			}
			calls := 0
			callback := func(func() error) error { calls++; return nil }
			if any(a.WithPhaseReservationV1(0, 1, callback)) != any(errOperationReservationInput) || calls != 0 {
				t.Fatal("retained exceeds initial")
			}
			ceiling, _ := kind.ceiling()
			holdOK(t, "phase admission competing hold", a.WithReservation(1, func() error {
				if any(a.WithPhaseReservationV1(ceiling, 0, callback)) != any(errOperationReservationCapacity) || calls != 0 {
					t.Fatal("full admission bypassed by zero retained")
				}
				accountMustHold(t, "phase refused unchanged", owner, a, 1)
				return nil
			}))
			for _, initial := range []uint64{0, 1, ceiling} {
				for _, retained := range []uint64{0, initial} {
					holdOK(t, "phase admitted", a.WithPhaseReservationV1(initial, retained, func(release func() error) error {
						accountMustHold(t, "phase initial", owner, a, initial)
						holdOK(t, "phase release", release())
						accountMustHold(t, "phase retained", owner, a, retained)
						return nil
					}))
					accountMustHold(t, "phase final", owner, a, 0)
				}
			}
		})
	}
	for _, limit := range []uint64{0, 805306367} {
		o := reservationOwner(t, limit)
		accountRun(t, "phase floor", o, TreeOperation, func(a *OperationAccount) {
			calls := 0
			err := a.WithPhaseReservationV1(0, 0, func(func() error) error { calls++; return nil })
			if any(err) != any(errOperationReservationCapacity) || calls != 0 || reservationLive(o) != 0 {
				t.Fatal("phase floor", err, calls)
			}
		})
	}
}

// phaseOnceV1 checks a live sibling and exact counters under concurrent calls.
func phaseOnceV1(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	accountRun(t, "phase bound", owner, TreeOperation, func(a *OperationAccount) {
		accountRun(t, "phase sibling", owner, TreeOperation, func(b *OperationAccount) {
			holdOK(t, "phase sibling hold", b.WithReservation(7, func() error {
				var escaped func() error
				marker := errors.New("phase callback")
				err := a.WithPhaseReservationV1(100, 70, func(release func() error) error {
					escaped = release
					if accountHeld(a) != 100 || accountHeld(b) != 7 || reservationLive(owner) != 107 {
						t.Fatal("phase full/sibling")
					}
					var wg sync.WaitGroup
					results := make(chan error, 32)
					for range 32 {
						wg.Go(func() { results <- release() })
					}
					wg.Wait()
					if accountHeld(a) != 70 || accountHeld(b) != 7 || reservationLive(owner) != 77 {
						t.Fatal("phase duplicate refund or foreign target")
					}
					for range 32 {
						holdOK(t, "phase concurrent result", <-results)
					}
					return marker
				})
				if any(err) != any(marker) || escaped() != nil || accountHeld(a) != 0 || accountHeld(b) != 7 || reservationLive(owner) != 7 {
					t.Fatal("phase exact error/escaped success/remainder", err)
				}
				holdOK(t, "phase escape without release", a.WithPhaseReservationV1(19, 4, func(release func() error) error { escaped = release; return nil }))
				first := escaped()
				if any(first) != any(errOperationReservationInput) || any(escaped()) != any(first) || accountHeld(b) != 7 || reservationLive(owner) != 7 {
					t.Fatal("phase stable escaped refusal", first)
				}
				return nil
			}))
		})
	})
}

// phaseAggregateV1 distinguishes the aggregate boundary from either ceiling.
func phaseAggregateV1(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	charges := []uint64{154611183, 154611183, 154611183, 154611183, 154611183, 32250353}
	reservationNested(t, "phase aggregate filler", owner, charges, func() {
		accountRun(t, "phase aggregate", owner, TreeOperation, func(a *OperationAccount) {
			calls := 0
			if err := a.WithPhaseReservationV1(101, 0, func(func() error) error { calls++; return nil }); any(err) != any(errOperationReservationCapacity) || calls != 0 || reservationLive(owner) != 805306268 {
				t.Fatal("phase aggregate one byte short", err, calls)
			}
			holdOK(t, "phase aggregate exact", a.WithPhaseReservationV1(100, 31, func(release func() error) error {
				if reservationLive(owner) != 805306368 || accountHeld(a) != 100 {
					t.Fatal("phase aggregate exact")
				}
				holdOK(t, "phase aggregate release", release())
				if reservationLive(owner) != 805306299 || accountHeld(a) != 31 {
					t.Fatal("phase aggregate retained")
				}
				return nil
			}))
			if reservationLive(owner) != 805306268 || accountHeld(a) != 0 {
				t.Fatal("phase aggregate cleanup")
			}
		})
	})
	if reservationLive(owner) != 0 {
		t.Fatal("phase foreign filler cleanup")
	}
}

// phaseErrorsV1 preserves nil, direct, wrapped, caused and typed-nil values.
func phaseErrorsV1(t *testing.T) {
	marker := errors.New("phase identity")
	var typed *struct{ error }
	for _, want := range []error{nil, marker, fmt.Errorf("phase wrapper: %w", marker), &struct{ error }{marker}, typed} {
		for _, reduced := range []bool{false, true} {
			owner := reservationOwner(t, 805306368)
			accountRun(t, "phase callback identity", owner, TreeOperation, func(a *OperationAccount) {
				got := a.WithPhaseReservationV1(100, 31, func(release func() error) error {
					if reduced {
						if err := release(); err != nil {
							return err
						}
					}
					return want
				})
				if any(got) != any(want) || accountHeld(a) != 0 || reservationLive(owner) != 0 {
					t.Fatal("phase callback identity/cleanup")
				}
				holdOK(t, "phase callback next reservation", a.WithReservation(1, func() error { return nil }))
			})
		}
	}
}

// phaseOutlivedV1 joins the holder after its account closes, retaining cleanup.
func phaseOutlivedV1(t *testing.T) {
	owner := reservationOwner(t, 805306368)
	ready, finish := make(chan func() error), make(chan struct{})
	done := make(chan error, 1)
	var a *OperationAccount
	var release func() error
	accountRun(t, "phase outlived", owner, TreeOperation, func(account *OperationAccount) {
		a = account
		go func() {
			done <- a.WithPhaseReservationV1(100, 23, func(release func() error) error {
				ready <- release
				<-finish
				return nil
			})
		}()
		release = <-ready
	})
	defer func() {
		close(finish)
		holdOK(t, "phase holder joined", <-done)
		accountMustHold(t, "phase joined cleanup", owner, a, 0)
	}()
	if !a.shared.closed || accountHeld(a) != 100 {
		t.Fatal("phase account did not close with live hold")
	}
	holdOK(t, "phase closed account release", release())
	accountMustHold(t, "phase closed account retained", owner, a, 23)
	holdOK(t, "phase closed account repeat", release())
	accountMustHold(t, "phase duplicate closed account release", owner, a, 23)
}

// phaseExitsV1 pins the original panic/Goexit and exact remainder cleanup.
func phaseExitsV1(t *testing.T) {
	for _, reduce := range []bool{false, true} {
		for _, exit := range accountExits(new(int)) {
			owner := reservationOwner(t, 805306368)
			var release func() error
			o := operationExit(owner, TreeOperation, func(a *OperationAccount) {
				_ = a.WithPhaseReservationV1(97, 29, func(r func() error) error {
					release = r
					if reduce {
						holdOK(t, "phase exit release", release())
					}
					exit.exit()
					return nil
				})
			})
			operationMustExit(t, "phase "+exit.name, o, exit)
			accountMustHold(t, "phase exit cleanup", owner, o.account, 0)
			if reduce && release() != nil || !reduce && any(release()) != any(errOperationReservationInput) {
				t.Fatal("phase exit escaped result")
			}
		}
	}
}
