package paircontrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

func policyChange(t *testing.T, p *policycontrol.Store, owner policycontrol.Owner, edit func(*policycontrol.Tx) error) {
	t.Helper()
	tx, err := p.Begin()
	require(t, err)
	if owner.Epoch == 0 {
		tx.Ownerless()
	} else {
		tx.RetainOwner(owner)
	}
	tx.Operation(policycontrol.ClassControl, 1)
	require(t, edit(tx))
	r, err := tx.Commit()
	require(t, err)
	if r.Truth != 2 {
		t.Fatal("actual P transaction was not NEW")
	}
}

func h1Policy(t *testing.T) (*policycontrol.Store, IntentV1) {
	t.Helper()
	return h1PolicyAt(t, directory(t))
}

func h1PolicyAt(t *testing.T, dir string) (*policycontrol.Store, IntentV1) {
	t.Helper()
	id, i := identity(), h1Value()
	p, err := policycontrol.Create(dir, id.Identity, policycontrol.NewInstallationProof{Identity: id.Identity})
	require(t, err)
	t.Cleanup(func() { require(t, p.Close()) })
	policyChange(t, p, policycontrol.Owner{}, func(tx *policycontrol.Tx) error {
		_, err := tx.ObserveIncident(i.H1Binding.Diagnosis)
		return err
	})
	tx, err := p.Begin()
	require(t, err)
	tx.AdmitOwner(policycontrol.OwnerH1, i.ID[:])
	tx.Operation(policycontrol.ClassControl, 1)
	require(t, tx.ConsumeIntent(i.H1Binding.Admission))
	r, err := tx.Commit()
	require(t, err)
	if seq, known := r.Sequence(); r.Truth != 2 || !known || seq != 2 {
		t.Fatal("actual original H1 admission epoch is not2")
	}
	v, err := p.View()
	require(t, err)
	if v.Sequence != 2 || !v.HasAttempt || v.Incident == nil || !v.Incident.Attempted || v.Incident.State != 2 {
		t.Fatal("actual P INTENT qualification differs")
	}
	i.H1Binding.ObservedPSequence = v.Sequence
	return p, i
}

func originalOwner(i IntentV1) policycontrol.Owner {
	return policycontrol.Owner{Kind: policycontrol.OwnerH1, Epoch: i.H1Binding.OwnerEpoch, Intent: append([]byte(nil), i.ID[:]...)}
}

func TestH1AdmissionAndDetachedBinding(t *testing.T) {
	p, i := h1Policy(t)
	v := selected()
	s, _ := existing(t, v)
	r, err := s.PersistIntentV1(context.Background(), 17, i, p)
	wantResult(t, r, err, ResultV1{2, 18, false}, "H1 actual admission did not write NEW")
	v.Sequence, v.Intent = 18, &i
	want := fixtureBytes(v)
	i.H1Binding.Diagnosis.Error[0] ^= 1
	i.H1Binding.Diagnosis.Source[0] ^= 1
	i.H1Binding.Diagnosis.Trigger[0] ^= 1
	i.H1Binding.Admission.Old[0] ^= 1
	i.H1Binding.Admission.Destination[0] ^= 1
	i.H1Binding.Admission.Ownership[0] ^= 1
	i.SourceRef.Opaque[0] ^= 1
	got, err := s.ObserveV1()
	require(t, err)
	if !bytes.Equal(fixtureBytes(got), want) {
		t.Fatal("stored nested input backing aliases the original caller")
	}
	got.Intent.H1Binding.Admission.Ownership[0] ^= 1
	got.Intent.H1Binding.Diagnosis.Error[0] ^= 1
	again, err := s.ObserveV1()
	require(t, err)
	if !bytes.Equal(fixtureBytes(again), want) {
		t.Fatal("returned nested P binding aliases the owner")
	}
	policyChange(t, p, originalOwner(i), func(tx *policycontrol.Tx) error { return tx.AutoBlock() })
	r, err = s.EndH1V1(context.Background(), 18, i.ID, p)
	wantResult(t, r, err, ResultV1{2, 19, false}, "mutated caller/returned backing changed next historical-owner operation")
}

func TestH1RefusesUnqualifiedCurrentP(t *testing.T) {
	for _, kind := range []string{"held_tx", "closed", "identity", "ownership", "diagnosis_height", "diagnosis_hash", "diagnosis_error", "diagnosis_source", "diagnosis_trigger", "old_location", "old_id", "destination", "destination_id", "observed_sequence", "observed_sequence_below", "extra_operator_p"} {
		t.Run(kind, func(t *testing.T) {
			p, i := h1Policy(t)
			s, dir := existing(t, selected())
			before := diskBytes(t, dir)
			var target error
			switch kind {
			case "held_tx":
				tx, err := p.Begin()
				require(t, err)
				defer func() {
					_, err := tx.Abort()
					require(t, err)
				}()
				target = policycontrol.ErrBusy
			case "closed":
				require(t, p.Close())
				target = policycontrol.ErrClosed
			case "identity":
				v := selected()
				v.Identity.ChainID[1] = 1
				s, dir = existing(t, v)
				before = diskBytes(t, dir)
			case "ownership":
				i.H1Binding.OwnerEpoch = 1
				i.H1Binding.Admission.Ownership[7] = 1
			case "diagnosis_height":
				i.H1Binding.Diagnosis.Height++
			case "diagnosis_hash":
				i.H1Binding.Diagnosis.Hash[1] = 1
			case "diagnosis_error":
				i.H1Binding.Diagnosis.Error[0] ^= 1
			case "diagnosis_source":
				i.H1Binding.Diagnosis.Source[0] ^= 1
			case "diagnosis_trigger":
				i.H1Binding.Diagnosis.Trigger[0] ^= 1
			case "destination":
				i.Destination.Location = "D18"
				i.H1Binding.Admission.Destination = leafBytes(i.Destination)
			case "destination_id":
				i.Destination.DatabaseID[1] = 1
				i.H1Binding.Admission.Destination = leafBytes(i.Destination)
			case "old_location", "old_id":
				v := selected()
				if kind == "old_location" {
					i.Old.Database.Location = "/another-old"
				} else {
					i.Old.Database.DatabaseID[1] = 1
				}
				i.H1Binding.Admission.Old = leafBytes(i.Old.Database)
				v.Selected = i.Old
				s, dir = existing(t, v)
				before = diskBytes(t, dir)
			case "observed_sequence":
				i.H1Binding.ObservedPSequence = 3
			case "observed_sequence_below":
				terminalPolicy(t, p, i, "live_advanced")
			case "extra_operator_p":
				i = replacement()
			}
			r, err := s.PersistIntentV1(context.Background(), 17, i, p)
			var e *ErrorV1
			if !errors.As(err, &e) || e.Operation != "persist_intent" || e.Code != "refused" {
				t.Fatalf("H1 current-P refusal tuple: %+v %v", r, err)
			}
			want := ResultV1{1, 17, false}
			if kind == "extra_operator_p" {
				want = ResultV1{}
			}
			if r != want || target != nil && !errors.Is(e.Cause, target) || !bytes.Equal(before, diskBytes(t, dir)) {
				t.Fatal("P refusal changed outer truth/cause/preimage")
			}
		})
	}
}

func terminalPolicy(t *testing.T, p *policycontrol.Store, i IntentV1, kind string) {
	t.Helper()
	if kind == "live" || kind == "rollback" {
		return
	}
	if kind == "live_advanced" {
		policyChange(t, p, originalOwner(i), func(tx *policycontrol.Tx) error {
			return tx.PutRow(policycontrol.KindAudit, []byte("live"), []byte("advance"))
		})
		return
	}
	policyChange(t, p, originalOwner(i), func(tx *policycontrol.Tx) error {
		if kind == "success" || kind == "observed_later" || kind == "nil_not_later" {
			return tx.RemoveOnSuccess()
		}
		return tx.AutoBlock()
	})
	if kind == "blocked_advanced" {
		p.RequestLatch()
		r, err := p.PersistLatch(policycontrol.LatchProof{PredicateTrue: true, Basis: (&policycontrol.Guard{}).Qualify()})
		require(t, err)
		if seq, known := r.Sequence(); r.Truth != 2 || !known || seq != 4 {
			t.Fatal("terminal ownerless latch did not commit NEW sequence4")
		}
	}
	if kind == "observed_later" {
		d := h1Value().H1Binding.Diagnosis
		d.Hash[1] = 1
		policyChange(t, p, policycontrol.Owner{}, func(tx *policycontrol.Tx) error {
			_, err := tx.ObserveIncident(d)
			return err
		})
	}
	if !strings.HasPrefix(kind, "manual_") {
		return
	}
	a := h1Value().H1Binding.Admission
	d := replacement().Destination
	d.DatabaseID[1], d.Location = 1, "D18"
	a.Destination = leafBytes(d)
	newID := [32]byte{0x45}
	if kind == "manual_same_id" {
		newID = i.ID
	}
	a.Ownership = append([]byte{0, 0, 0, 0, 0, 0, 0, 4}, newID[:]...)
	switch kind {
	case "manual_same_epoch":
		a.Ownership[7] = 2
	case "manual_short_owner":
		a.Ownership = a.Ownership[:39]
	case "manual_future_epoch":
		a.Ownership[7] = 5
	case "manual_bad_old":
		a.Old = []byte{1}
	case "manual_bad_destination":
		a.Destination = []byte{2}
	case "manual_absolute_destination":
		d.Form, d.Location = 1, "/db/D18"
		a.Destination = leafBytes(d)
	}
	tx, err := p.Begin()
	require(t, err)
	tx.AdmitOwner(policycontrol.OwnerH1, newID[:])
	tx.Operation(policycontrol.ClassControl, 1)
	require(t, tx.ConsumeIntent(a))
	pr, err := tx.Commit()
	require(t, err)
	if pr.Truth != 2 {
		t.Fatal("new manual owner was not admitted")
	}
	view, err := p.View()
	require(t, err)
	if view.Sequence != 4 || view.Receipt.Owner.Kind != policycontrol.OwnerH1 || view.Receipt.Owner.Epoch != 4 || !bytes.Equal(view.Receipt.Owner.Intent, newID[:]) {
		t.Fatal("actual new owner/epoch differs from the independently supplied manual witness")
	}
	if kind == "manual_same_d" {
		owner := policycontrol.Owner{Kind: policycontrol.OwnerH1, Epoch: 4, Intent: newID[:]}
		policyChange(t, p, owner, func(tx *policycontrol.Tx) error { return tx.RemoveOnSuccess() })
		diagnosis := i.H1Binding.Diagnosis
		diagnosis.Hash[1] = 2
		policyChange(t, p, policycontrol.Owner{}, func(tx *policycontrol.Tx) error {
			_, err := tx.ObserveIncident(diagnosis)
			return err
		})
		tx, err := p.Begin()
		require(t, err)
		newID = [32]byte{0x46}
		a = h1Value().H1Binding.Admission
		a.Ownership = append([]byte{0, 0, 0, 0, 0, 0, 0, 7}, newID[:]...)
		tx.AdmitOwner(policycontrol.OwnerH1, newID[:])
		tx.Operation(policycontrol.ClassControl, 1)
		require(t, tx.ConsumeIntent(a))
		pr, err := tx.Commit()
		require(t, err)
		if seq, known := pr.Sequence(); pr.Truth != 2 || !known || seq != 7 {
			t.Fatal("new incident did not lawfully admit original D under fresh owner7")
		}
		view, err := p.View()
		require(t, err)
		if view.Receipt.Owner.Kind != policycontrol.OwnerH1 || view.Receipt.Owner.Epoch != 7 || !bytes.Equal(view.Receipt.Owner.Intent, newID[:]) {
			t.Fatal("new incident owner is not the actual independently supplied owner7")
		}
	}
	if kind == "manual_blocked" {
		owner := policycontrol.Owner{Kind: policycontrol.OwnerH1, Epoch: 4, Intent: newID[:]}
		policyChange(t, p, owner, func(tx *policycontrol.Tx) error { return tx.AutoBlock() })
	}
}

func TestTerminalH1Bookkeeping(t *testing.T) {
	for _, kind := range []string{"live", "live_advanced", "blocked", "blocked_advanced", "blocked_not_later", "success", "observed_later", "manual_later", "manual_blocked", "manual_same_epoch", "manual_same_id", "manual_same_d", "manual_short_owner", "manual_future_epoch", "manual_bad_old", "manual_bad_destination", "manual_absolute_destination", "blocked_changed_diagnosis", "rollback", "nil_not_later", "stale_outer", "precommit", "unknown", "postcommit"} {
		t.Run(kind, func(t *testing.T) {
			p, i := h1Policy(t)
			v := selected()
			s, dir := existing(t, v)
			r, err := s.PersistIntentV1(context.Background(), 17, i, p)
			wantResult(t, r, err, ResultV1{2, 18, false}, "H1 setup intent not NEW")
			r, err = s.RetireV1(context.Background(), 18, i.ID, reference(), p)
			wantResult(t, r, err, ResultV1{2, 19, false}, "H1 no-selection retirement not NEW")
			v.Sequence, v.Selector, v.Selected, v.Intent = 19, 3, nil, &i
			v.Retired = &RetirementV1{originalPair(), 2, reference()}
			terminalPolicy(t, p, i, kind)
			if kind == "rollback" || kind == "nil_not_later" || kind == "blocked_not_later" || kind == "blocked_changed_diagnosis" {
				require(t, s.CloseV1())
				if kind == "blocked_changed_diagnosis" {
					v.Intent.H1Binding.Diagnosis.Error[0] ^= 1
				} else {
					v.Intent.H1Binding.ObservedPSequence = 3
				}
				writeFixture(t, dir, fixtureBytes(v))
				s, err = OpenV1(dir, identity())
				require(t, err)
				releaseAtEnd(t, s)
			}
			beforeP, err := p.View()
			require(t, err)
			if kind == "blocked_advanced" && (beforeP.Sequence != 4 || beforeP.Receipt.Owner.Kind != 1 || beforeP.Receipt.Owner.Epoch != 4 || len(beforeP.Receipt.Owner.Intent) != 0 || beforeP.Incident == nil || beforeP.Incident.State != 3) {
				t.Fatal("terminal sequence4 did not retain AUTO_BLOCKED with an ownerless receipt")
			}
			before := diskBytes(t, dir)
			o := installFaults(t, s)
			if kind == "blocked" {
				t.Run("retire_refused", func(t *testing.T) {
					r, err = s.RetireV1(context.Background(), 19, i.ID, reference(), p)
					wantLocal(t, r, err, "retire", "refused", ResultV1{1, 19, false})
					wantRecord(t, s, v)
				})
				t.Run("retry_refused", func(t *testing.T) {
					r, err = s.PersistIntentV1(context.Background(), 19, i, p)
					wantLocal(t, r, err, "persist_intent", "refused", ResultV1{1, 19, false})
					wantRecord(t, s, v)
				})
				if len(o.events) != 0 {
					t.Fatal("terminal P admitted a live H1 operation or file effect")
				}
			}
			expected := uint64(19)
			if kind == "stale_outer" {
				expected = 18
			}
			if event := map[string]string{"precommit": "modify:A", "unknown": "sync:A", "postcommit": "finish:B"}[kind]; event != "" {
				o = installFaults(t, s, faultAt{event, 1, errors.New("file fault"), false})
			}
			var latched *ErrorV1
			r, err = s.EndH1V1(context.Background(), expected, i.ID, p)
			switch kind {
			case "live", "live_advanced":
				wantLocal(t, r, err, "end_h1", "refused", ResultV1{1, 19, false})
			case "rollback", "nil_not_later", "blocked_not_later", "blocked_changed_diagnosis", "manual_same_epoch", "manual_same_id", "manual_same_d", "manual_short_owner", "manual_future_epoch", "manual_bad_old", "manual_bad_destination", "manual_absolute_destination":
				wantLocal(t, r, err, "end_h1", "integrity", ResultV1{1, 19, false})
				if len(o.events) != 0 {
					t.Fatal("terminal qualification rejection acquired outer OS effects")
				}
			case "stale_outer":
				wantLocal(t, r, err, "end_h1", "stale", ResultV1{1, 19, false})
			case "precommit":
				wantLocal(t, r, err, "end_h1", "precommit", ResultV1{1, 19, false})
			case "unknown":
				latched = wantLocal(t, r, err, "end_h1", "unresolved", ResultV1{3, 0, true})
			case "postcommit":
				latched = wantLocal(t, r, err, "end_h1", "postcommit_new", ResultV1{2, 20, true})
			default:
				wantResult(t, r, err, ResultV1{2, 20, false}, "terminal bookkeeping result")
				v.Sequence, v.Intent = 20, nil
			}
			afterP, err := p.View()
			require(t, err)
			if !reflect.DeepEqual(beforeP, afterP) {
				t.Fatal("EndH1 overwrote current P/new owner")
			}
			if latched == nil {
				if r.Truth == 1 && !bytes.Equal(before, diskBytes(t, dir)) {
					t.Fatal("OLD changed complete bookkeeping")
				}
				wantRecord(t, s, v)
			} else {
				old, backup := v, recordFile(42, v)
				v.Sequence, v.Intent = 20, nil
				if r.Truth == 2 {
					backup = recordFile(43, v)
				}
				checkBlockedNext(t, s, o, latched, r, old, v)
				wantFiles(t, dir, recordFile(43, v), backup)
			}
			require(t, s.CloseV1())
			s, err = OpenV1(dir, identity())
			require(t, err)
			releaseAtEnd(t, s)
			wantRecord(t, s, v)
			if _, err := os.Stat(filepath.Join(dir, "D17")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("historical D recreated")
			}
			require(t, s.CloseV1())
		})
	}
}

// recoverRow is a state of both files at the one read after a lost acknowledgement.
type recoverRow struct {
	name   string
	a, b   any
	faults []faultAt
	code   string
	result ResultV1
	cause  error
}

// otherSource is a valid record at the sequence of the new one with another source reference.
func otherSource() RecordV1 {
	v := intended()
	v.Intent.SourceRef.Opaque[0] ^= 1
	return v
}

func classifiedRecoverRows() []recoverRow {
	old, next := recordFile(40, selected()), recordFile(41, intended())
	unknown := ResultV1{3, 0, true}
	rows := []recoverRow{
		{"new", next, next, nil, "postcommit_new", ResultV1{2, 18, true}, nil},
		{"old", old, old, nil, "postcommit_old", ResultV1{1, 17, true}, nil},
		{"new_at_two_generations", next, recordFile(40, intended()), nil, "postcommit_new", ResultV1{2, 18, true}, nil},
		{"old_at_two_generations", recordFile(41, selected()), old, nil, "postcommit_old", ResultV1{1, 17, true}, nil},
		{"working_new_backup_old", next, old, nil, "unresolved", unknown, nil},
		{"working_old_backup_new", old, next, nil, "unresolved", unknown, nil},
		{"working_new_backup_other", next, recordFile(41, otherSource()), nil, "unresolved", unknown, nil},
		{"working_other_backup_new", recordFile(41, otherSource()), next, nil, "unresolved", unknown, nil},
	}
	for _, other := range []struct {
		name string
		base RecordV1
		edit func(*RecordV1)
	}{
		{"neither", selected(), func(v *RecordV1) { v.Sequence = 99 }},
		{"neither_old_identity", selected(), func(v *RecordV1) { v.Identity.ChainID[1] = 1 }},
		{"neither_old_selected", selected(), func(v *RecordV1) { v.Selected.AuthoritySequence++ }},
		{"neither_identity", intended(), func(v *RecordV1) { v.Identity.ChainID[1] = 1 }},
		{"neither_selected", intended(), func(v *RecordV1) {
			v.Selected.AuthoritySequence++
			v.Intent.Old.AuthoritySequence++
		}},
		{"neither_source", otherSource(), func(*RecordV1) {}},
		{"neither_comparand", intended(), func(v *RecordV1) { v.Intent.ComparandRef.OwnerID[1] = 1 }},
		{"neither_destination", intended(), func(v *RecordV1) { v.Intent.Destination.DatabaseID[1] = 1 }},
	} {
		v := other.base
		other.edit(&v)
		rows = append(rows, recoverRow{other.name, recordFile(41, v), recordFile(41, v), nil, "unresolved", unknown, nil})
	}
	return rows
}

// refusedRecoverRows puts the listed refused states into one file and the new record into the other.
func refusedRecoverRows() []recoverRow {
	next, unknown := recordFile(41, intended()), ResultV1{3, 0, true}
	fault := errors.New("file fault")
	denied, failed := fmt.Errorf("refused opening: %w", syscall.EPERM), fmt.Errorf("failed opening: %w", syscall.EIO)
	var rows []recoverRow
	for _, refused := range []struct {
		name, verb string
		state      any
		code       string
		cause      error
	}{
		{"denied_one_byte", "open:", []byte{0}, "unreadable", denied},
		{"denied_directory", "open:", "directory", "unreadable", denied},
		{"denied_fifo", "open:", "fifo", "unreadable", denied},
		{"denied_absent", "open:", nil, "unreadable", denied},
		{"failed_empty", "open:", []byte{}, "unreadable", failed},
		{"longer", "", append(bytes.Clone(next), 0), "integrity", errShapeV1},
		{"damaged", "", changed(next, 17), "integrity", errShapeV1},
		{"zero_length", "", []byte{}, "integrity", errShapeV1},
		{"empty_frame", "", controlFile(0, nil), "integrity", errShapeV1},
		{"undecoded", "", controlFile(41, fixtureBytes(intended())[:404]), "integrity", errShapeV1},
		{"directory", "", "directory", "unreadable", errShapeV1},
		{"absent", "", nil, "missing", os.ErrNotExist},
		{"failed_open", "open:", next, "unreadable", fault},
		{"failed_read", "read:", next, "unreadable", fault},
		{"failed_close", "close:", next, "unreadable", fault},
		{"failed_stat", "stat:", next, "unreadable", os.ErrClosed},
		{"longer_failed_close", "close:", append(bytes.Clone(next), 0), "unreadable", fault},
	} {
		a, b := recoverRow{"working_" + refused.name, refused.state, next, nil, refused.code, unknown, refused.cause}, recoverRow{"backup_" + refused.name, next, refused.state, nil, refused.code, unknown, refused.cause}
		if refused.verb != "" {
			a.faults, b.faults = []faultAt{{refused.verb + "A", 1, refused.cause, false}}, []faultAt{{refused.verb + "B", 1, refused.cause, false}}
		}
		rows = append(rows, a, b)
	}
	for _, late := range lateReadFaults("A", fault) {
		rows = append(rows, recoverRow{"working_" + late.name, next, next, []faultAt{late.fault}, "unreadable", unknown, fault})
	}
	for _, late := range lateReadFaults("B", fault) {
		rows = append(rows, recoverRow{"backup_" + late.name, next, next, []faultAt{late.fault}, "unreadable", unknown, fault})
	}
	return append(rows, blankAndTwoRefusalRows()...)
}

// blankAndTwoRefusalRows denies the opening of an empty file, which counts as a blank one, or refuses
// both files, also with the same code and cause.
func blankAndTwoRefusalRows() []recoverRow {
	next, unknown := recordFile(41, intended()), ResultV1{3, 0, true}
	rows := []recoverRow{
		{"working_denied_empty", []byte{}, next, []faultAt{{"open:A", 1, syscall.EACCES, false}}, "integrity", unknown, errShapeV1},
		{"backup_denied_empty", next, []byte{}, []faultAt{{"open:B", 1, syscall.EACCES, false}}, "integrity", unknown, errShapeV1},
	}
	for _, a := range oneFileRefusals("A") {
		for _, b := range oneFileRefusals("B") {
			rows = append(rows, recoverRow{"working_" + a.name + "_backup_" + b.name, a.state, b.state, append(slices.Clone(a.faults), b.faults...), a.code, unknown, a.cause})
		}
	}
	return rows
}

// oneFileRefusal is a state of one file that a recovery refuses.
type oneFileRefusal struct {
	name   string
	state  any
	faults []faultAt
	code   string
	cause  error
}

// oneFileRefusals lists the refusals of one file. The injected errors differ between the two files, so
// a pair shows whose cause counts.
func oneFileRefusals(leaf string) []oneFileRefusal {
	next, fault := recordFile(41, intended()), errors.New("fault of "+leaf)
	denied := fmt.Errorf("refused opening of %s: %w", leaf, syscall.EACCES)
	return []oneFileRefusal{
		{"denied_opening", []byte{0}, []faultAt{{"open:" + leaf, 1, denied, false}}, "unreadable", denied},
		{"failed_stat", next, []faultAt{{event: "stat:" + leaf, nth: 1}}, "unreadable", os.ErrClosed},
		{"failed_read", next, []faultAt{{"read:" + leaf, 1, fault, false}}, "unreadable", fault},
		{"failed_close", next, []faultAt{{"close:" + leaf, 1, fault, false}}, "unreadable", fault},
		{"directory", "directory", nil, "unreadable", errShapeV1},
		{"absent", nil, nil, "missing", os.ErrNotExist},
		{"longer", append(bytes.Clone(next), 0), nil, "integrity", errShapeV1},
		{"damaged", changed(next, 17), nil, "integrity", errShapeV1},
		{"zero_length", []byte{}, nil, "integrity", errShapeV1},
		{"zero_bytes", make([]byte, 16896), nil, "integrity", errShapeV1},
		{"empty_frame", controlFile(0, nil), nil, "integrity", errShapeV1},
		{"undecoded", controlFile(41, fixtureBytes(intended())[:404]), nil, "integrity", errShapeV1},
		{"denied_empty", []byte{}, []faultAt{{"open:" + leaf, 1, denied, false}}, "integrity", errShapeV1},
	}
}

// recoverSteps gives the calls of the one read of a file in the state of the row.
func (row recoverRow) recoverSteps(leaf string, state any) string {
	failed := func(verb string) bool {
		return slices.ContainsFunc(row.faults, func(f faultAt) bool { return f.event == verb+leaf })
	}
	switch {
	case state == nil || failed("open:"):
		return "open:" + leaf
	case state == "directory" || failed("stat:"):
		return "open:" + leaf + " close:" + leaf
	default:
		return "open:" + leaf + " read:" + leaf + " close:" + leaf
	}
}

func TestLostAcknowledgementRecovery(t *testing.T) {
	for _, row := range slices.Concat(classifiedRecoverRows(), refusedRecoverRows()) {
		t.Run(row.name, func(t *testing.T) { checkRecovery(t, row) })
	}
	t.Run("written_files", testRecoveryOfWrittenFiles)
	for _, leaf := range []string{"A", "B"} {
		fault := errors.New("read")
		failedRead := examinedRefusal{"failed_read_" + leaf, recordFile(41, intended()), []faultAt{{"read:" + leaf, 1, fault, false}}, fault}
		for _, refused := range append(examinedRefusals(leaf), failedRead) {
			t.Run("failed_close_after_"+refused.name, func(t *testing.T) { checkExaminedRecovery(t, leaf, refused) })
		}
	}
}

// checkExaminedRecovery fails the close of a file that was refused before or at its first read.
func checkExaminedRecovery(t *testing.T, leaf string, refused examinedRefusal) {
	a, b, closing := any(recordFile(41, intended())), refused.state, errors.New("close")
	if leaf == "A" {
		a, b = b, a
	}
	faults := append(slices.Clone(refused.faults), faultAt{"close:" + leaf, 1, closing, false})
	checkRecovery(t, recoverRow{refused.name, a, b, faults, "unreadable", ResultV1{3, 0, true}, refused.cause}, closing)
}

// testRecoveryOfWrittenFiles recovers twice from the files that the transition wrote and then opens
// again.
func testRecoveryOfWrittenFiles(t *testing.T) {
	s, dir := existing(t, selected())
	o := installFaults(t, s, faultAt{"ack", 1, errors.New("lost"), false})
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	original := wantLocal(t, r, err, "persist_intent", "unresolved", ResultV1{3, 0, true})
	r, err = s.RecoverV1()
	wantCauses(t, wantLocal(t, r, err, "recover", "postcommit_new", ResultV1{2, 18, true}), original)
	r, err = s.RecoverV1()
	wantCauses(t, wantLocal(t, r, err, "recover", "unresolved", ResultV1{2, 18, true}), original)
	wantObserved(t, s, intended(), original)
	wantSteps(t, o, writeA, writeB, "ack", readA, readB)
	wantConsumed(t, o)
	wantFiles(t, dir, recordFile(41, intended()), recordFile(41, intended()))
	require(t, s.CloseV1())
	wantNextOpen(t, dir, intended(), 41)
}

// checkRecovery changes the files under the held lock only to reach the listed states. This is no
// lawful second writer. The given causes follow the cause of the row.
func checkRecovery(t *testing.T, row recoverRow, after ...error) {
	s, dir := existing(t, selected())
	ack := errors.New("acknowledgement lost")
	o := installFaults(t, s, faultAt{"ack", 1, ack, false})
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	original := wantLocal(t, r, err, "persist_intent", "unresolved", ResultV1{3, 0, true})
	wantCauses(t, original, ack)
	wantSteps(t, o, writeA, writeB, "ack")
	place(t, dir, leafA, row.a)
	place(t, dir, leafB, row.b)
	setOtherMode(t, dir)
	before := diskBytes(t, dir)
	o.resetCounts()
	o.faults = row.faults
	r, err = s.RecoverV1()
	e := wantLocal(t, r, err, "recover", row.code, row.result)
	retained := wantRecoverCauses(t, e, original, row.cause, after...)
	wantSteps(t, o, row.recoverSteps("A", row.a), row.recoverSteps("B", row.b))
	wantConsumed(t, o)
	checkAfterRecovery(t, s, o, row.result, retained)
	if !bytes.Equal(before, diskBytes(t, dir)) {
		t.Fatal("recovery changed the installation")
	}
	require(t, s.CloseV1())
}

// wantRecoverCauses requires the original error, the refused file and then the given causes. It
// returns the error that later calls carry.
func wantRecoverCauses(t *testing.T, e, original *ErrorV1, refused error, after ...error) *ErrorV1 {
	t.Helper()
	if refused == nil {
		wantCauses(t, e, original)
		return original
	}
	leaves := causeLeaves(e.Cause)
	if len(leaves) != 2+len(after) || !sameError(leaves[0], original) || !errors.Is(leaves[1], refused) || !slices.Equal(leaves[2:], after) {
		t.Fatalf("recovery causes %v", leaves)
	}
	return e
}

// checkAfterRecovery requires the classified result and record without a further file call.
func checkAfterRecovery(t *testing.T, s *Store, o *observedFS, result ResultV1, retained *ErrorV1) {
	t.Helper()
	n, want := len(o.events), RecordV1{}
	switch result.Truth {
	case OLDV1:
		want = selected()
	case NEWV1:
		want = intended()
	case UNKNOWNV1:
	}
	wantObserved(t, s, want, retained)
	r, err := s.RecoverV1()
	e := wantLocal(t, r, err, "recover", "unresolved", result)
	if !sameError(e.Cause, retained) {
		t.Fatal("second recovery replaced the retained error")
	}
	r, err = s.RecordDamageV1(context.Background(), result.Sequence, originalPair(), reference())
	e = wantLocal(t, r, err, "damage", "unresolved", result)
	if !sameError(e.Cause, retained) {
		t.Fatal("blocked mutator replaced the retained error")
	}
	wantEvents(t, o, n)
	wantHeldLock(t, s)
}

type outerNilError struct{}

func (*outerNilError) Error() string { return "typed nil filesystem cause" }

func TestEnteredPCallbackRetainsOuterDisposition(t *testing.T) {
	var typedNil *outerNilError
	for _, cause := range []error{policycontrol.ErrBusy, fmt.Errorf("filesystem: %w", policycontrol.ErrUnresolved), typedNil} {
		for _, event := range []string{"modify:A", "sync:A", "finish:B", "ack"} {
			t.Run(event+fmt.Sprintf("/%T", cause), func(t *testing.T) {
				p, i := h1Policy(t)
				s, _ := existing(t, selected())
				o := installFaults(t, s, faultAt{event, 1, cause, false})
				r, err := s.PersistIntentV1(context.Background(), 17, i, p)
				want, code := ResultV1{1, 17, false}, "precommit"
				if event == "finish:B" {
					want, code = ResultV1{2, 18, true}, "postcommit_new"
				}
				if event == "sync:A" || event == "ack" {
					want, code = ResultV1{3, 0, true}, "unresolved"
				}
				e := wantLocal(t, r, err, "persist_intent", code, want)
				wantCauses(t, e, cause)
				wantConsumed(t, o)
				if o.count("modify:A") != 1 {
					t.Fatal("actual callback was not entered")
				}
				if event == "ack" {
					r, err = s.RecoverV1()
					wantCauses(t, wantLocal(t, r, err, "recover", "postcommit_new", ResultV1{2, 18, true}), e)
				}
				if event != "modify:A" {
					next := selected()
					next.Sequence, next.Intent = 18, &i
					checkBlockedNext(t, s, o, e, r, selected(), next)
				}
				tx, err := p.Begin()
				require(t, err)
				_, err = tx.Abort()
				require(t, err)
			})
		}
	}
}

func TestRegularBoundedReadAndGrowth(t *testing.T) {
	old := recordFile(40, selected())
	for _, row := range []struct {
		name string
		a    any
		code string
	}{
		{"fifo", "fifo", "unreadable"},
		{"zero", []byte{}, "integrity"},
		{"growth", append(bytes.Clone(old), 0), "integrity"},
		{"truncated", old[:len(old)-1], "integrity"},
		{"far_above_limit", make([]byte, 1<<20), "integrity"},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := installation(t, row.a, nil)
			before := diskBytes(t, dir)
			s, o, err := openWith(t, dir)
			_ = wantNilStore(t, s, err, "open", row.code)
			wantUnchanged(t, o, dir, before)
			if o.count("ack") != 0 || o.readBytes > 16897 {
				t.Fatalf("refused open made %d acknowledgements and read %d bytes", o.count("ack"), o.readBytes)
			}
		})
	}
}

func TestOriginalObservationSurvivesUnrelatedPAdvances(t *testing.T) {
	p, i := h1Policy(t)
	advance := func(key string) {
		policyChange(t, p, originalOwner(i), func(tx *policycontrol.Tx) error {
			return tx.PutRow(policycontrol.KindAudit, []byte(key), []byte("unrelated"))
		})
	}
	advance("before")
	view, err := p.View()
	require(t, err)
	if view.Sequence != 3 || view.ControlSequence != 2 || view.Receipt.Owner.Kind != 3 || view.Receipt.Owner.Epoch != 2 || !bytes.Equal(view.Receipt.Owner.Intent, i.ID[:]) {
		t.Fatal("fixture did not advance P while retaining the original admitted H1 owner")
	}
	i.H1Binding.ObservedPSequence = view.Sequence
	s, dir := existing(t, selected())
	r, err := s.PersistIntentV1(context.Background(), 17, i, p)
	wantResult(t, r, err, ResultV1{2, 18, false}, "valid epoch below original protected observation was refused")
	advance("after")
	v := selected()
	v.Sequence, v.Intent = 18, &i
	o := installFaults(t, s)
	r, err = s.PersistIntentV1(context.Background(), 18, i, p)
	require(t, err)
	if r != (ResultV1{1, 18, false}) || len(o.events) != 0 {
		t.Fatal("same H1 intent retry lost original observation or performed I/O")
	}
	wantRecord(t, s, v)
	r, err = s.RetireV1(context.Background(), 18, i.ID, reference(), p)
	wantResult(t, r, err, ResultV1{2, 19, false}, "advanced P sequence prevented retirement of the original admission")
	v.Sequence, v.Selector, v.Selected, v.Intent = 19, 3, nil, &i
	v.Retired = &RetirementV1{originalPair(), 2, reference()}
	wantRecord(t, s, v)
	require(t, s.CloseV1())
	s, err = OpenV1(dir, identity())
	require(t, err)
	releaseAtEnd(t, s)
	wantRecord(t, s, v)
	policyChange(t, p, originalOwner(i), func(tx *policycontrol.Tx) error { return tx.AutoBlock() })
	r, err = s.EndH1V1(context.Background(), 19, i.ID, p)
	wantResult(t, r, err, ResultV1{2, 20, false}, "terminal bookkeeping returned the wrong outer result")
	v.Sequence, v.Intent = 20, nil
	wantRecord(t, s, v)
	require(t, s.CloseV1())
}

func TestNewOuterH1OwnerRejectsHistoricalEnd(t *testing.T) {
	p, i := h1Policy(t)
	s, _ := existing(t, selected())
	_, err := s.PersistIntentV1(context.Background(), 17, i, p)
	require(t, err)
	terminalPolicy(t, p, i, "manual_later")
	_, err = s.EndH1V1(context.Background(), 18, i.ID, p)
	require(t, err)
	newIntent := h1Value()
	newIntent.ID = [32]byte{0x45}
	newIntent.Destination.Location, newIntent.Destination.DatabaseID[1] = "D18", 1
	h := newIntent.H1Binding
	h.OwnerEpoch, h.ObservedPSequence, h.OwnerIntent = 4, 4, newIntent.ID
	h.Admission.Destination = leafBytes(newIntent.Destination)
	h.Admission.Ownership = append([]byte{0, 0, 0, 0, 0, 0, 0, 4}, newIntent.ID[:]...)
	r, err := s.PersistIntentV1(context.Background(), 19, newIntent, p)
	wantResult(t, r, err, ResultV1{2, 20, false}, "separately admitted new outer owner was not persisted")
	v := selected()
	v.Sequence, v.Intent = 20, &newIntent
	for _, expected := range []uint64{18, 20} {
		before := diskBytes(t, s.dir)
		r, err := s.EndH1V1(context.Background(), expected, i.ID, p)
		wantLocal(t, r, err, "end_h1", "stale", ResultV1{1, 20, false})
		if !bytes.Equal(before, diskBytes(t, s.dir)) {
			t.Fatal("historical cleanup overwrote newer outer owner")
		}
		wantRecord(t, s, v)
	}
}

func TestRecoveryRetainsActualPhysicalWriter(t *testing.T) {
	s, dir := existing(t, selected())
	o := installFaults(t, s, faultAt{"ack", 1, errors.New("ack"), false})
	r, err := s.PersistIntentV1(context.Background(), 17, replacement(), nil)
	original := wantLocal(t, r, err, "persist_intent", "unresolved", ResultV1{3, 0, true})
	o.block, o.entered, o.resume = "open:A", make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	var recovered ResultV1
	var recoveryError error
	go func() {
		defer close(done)
		recovered, recoveryError = s.RecoverV1()
	}()
	defer func() {
		close(o.resume)
		await(t, done)
		wantLocal(t, recovered, recoveryError, "recover", "postcommit_new", ResultV1{2, 18, true})
		checkBlockedNext(t, s, o, original, recovered, selected(), intended())
	}()
	await(t, o.entered)
	fresh, err := OpenV1(dir, identity())
	if fresh != nil {
		require(t, fresh.CloseV1())
		t.Fatal("recovery released actual inode writer before protected read")
	}
	wantNilStore(t, fresh, err, "open", "busy")
}
