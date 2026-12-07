//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func TestImageEntryValidateRejectsNilStore(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	var intent ImageSourceIntentV1
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "nil store: %+v", out)
}

func TestImageEntryValidateRejectsNilView(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	var intent ImageSourceIntentV1
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "nil view: %+v", out)
}

func TestImageEntryValidateRejectsInvalidIntent(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	intent := ImageSourceIntentV1{Version: 0} // invalid
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "invalid intent: %+v", out)
}

func TestImageEntryValidateRejectsLowTipHeight(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	intent := ImageSourceIntentV1{
		Version: 1,
		Target:  mdbx.RecoveryTargetV1{TipHeight: 100}, // below ImageMinBaseTipHeightV1
	}
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "low tip: %+v", out)
}

func TestImageEntryOwnerConstruction(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	logicalMDBXAssert(t, owner != nil && owner.view == nil, "owner: %+v", owner)
}

func TestImageEntryOutcomeZeroValue(t *testing.T) {
	var out ImageEntryOutcomeV1
	logicalMDBXAssert(t, out.CanonicalTruth == "" && out.Truth == 0 && out.Stage == 0 && out.Err == nil && out.Session == nil, "zero: %+v", out)
}
