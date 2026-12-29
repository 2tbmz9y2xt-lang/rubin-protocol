package node

import (
	"errors"
	"reflect"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

// canonicalImageSource binds one synchronous, package-owned observation to the protected image.
// The observer borrows the outer guard and acquires no owner locks.
type canonicalImageSource struct {
	current  consensus.CanonicalImageFacts
	registry *consensus.CanonicalImageRegistry
	read     func() consensus.CanonicalImageResult
}

// captureCanonicalImage borrows the caller's admission or transition guard.
// A failed source observation precedes comparison with the caller's local expectation.
func (s *ChainState) captureCanonicalImage(expected consensus.CanonicalImageFacts) consensus.CanonicalImageResult {
	source := s.imageSource
	if source.read == nil {
		return consensus.CanonicalImageResult{Kind: consensus.CanonicalImageUnavailable, Cause: consensus.ImageSourceMissing}
	}
	got := source.read()
	switch got.Kind {
	case consensus.CanonicalImagePresent:
		if got.Cause == nil {
			checked := source.current.CheckedCurrentImage(got.Value, source.registry)
			return matchImageExpectation(checked, expected)
		}
	case consensus.CanonicalImageUnavailable, consensus.CanonicalImageStoreIntegrity, consensus.CanonicalImageLocalInvariant:
		if got.Value == nil && singleImageCause(got.Cause) {
			return got
		}
	}
	return consensus.CanonicalImageResult{Kind: consensus.CanonicalImageLocalInvariant, Cause: consensus.ImageInvalidCarrier}
}

// singleImageCause follows the package-owned chain without accepting a fork or a nil child.
func singleImageCause(cause error) bool {
	for imageCausePresent(cause) {
		if group, ok := any(cause).(interface{ Unwrap() []error }); ok {
			parts := group.Unwrap()
			if len(parts) != 1 {
				return false
			}
			cause = parts[0]
			continue
		}
		cause = errors.Unwrap(cause)
		if cause == nil {
			return true
		}
	}
	return false
}

// imageCausePresent rejects nil error values without invoking their methods.
func imageCausePresent(cause error) bool {
	value := reflect.ValueOf(cause)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return !value.IsNil()
	default:
		return value.IsValid()
	}
}

// capturePreparedImage uses only the supplied final facts and the validated activation registry.
func (s *ChainState) capturePreparedImage(offered, expected consensus.CanonicalImageFacts, registry *consensus.CanonicalImageRegistry) consensus.CanonicalImageResult {
	got := consensus.PreparedCanonicalImageEvidence(offered, registry)
	return matchImageExpectation(got, expected)
}

// matchImageExpectation compares a verified image only after the producer has classified its result.
func matchImageExpectation(got consensus.CanonicalImageResult, expected consensus.CanonicalImageFacts) consensus.CanonicalImageResult {
	if got.Kind == consensus.CanonicalImagePresent && !reflect.DeepEqual(got.Value.CanonicalImageFacts, expected) {
		return consensus.CanonicalImageResult{Kind: consensus.CanonicalImageLocalInvariant, Cause: consensus.ImageInvalidCarrier}
	}
	return got
}
