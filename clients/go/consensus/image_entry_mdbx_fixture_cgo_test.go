//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func TestImageEntryFixtureFirstInstallRejection(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	intent := ImageSourceIntentV1{
		Version: 1,
		Target:  mdbx.RecoveryTargetV1{TipHeight: 100},
	}
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "first install rejection: %+v", out)
}

func TestImageEntryFixtureRetryRejection(t *testing.T) {
	owner := NewImageEntryOwnerV1(nil)
	intent := ImageSourceIntentV1{
		Version: 1,
		Target:  mdbx.RecoveryTargetV1{TipHeight: 100},
	}
	out := owner.EnterImageTargetMDBX(nil, nil, intent)
	logicalMDBXAssert(t, out.CanonicalTruth == "OLD" && out.Err != nil, "retry rejection: %+v", out)
}
