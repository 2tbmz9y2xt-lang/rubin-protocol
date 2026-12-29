package paircontrol

import "context"

// SelectFirstV1 replaces only the exact unselected record at sequence zero with the given
// pair at sequence one. Identity and pair shape, including CURRENT 1 and LAG 2, are checked
// before context, contention and owner state. A sequence other than zero is stale, a
// different installation is an identity refusal, and another selector is refused.
// Known results survive an accompanying error, and an open owner returns a latched result
// unchanged. The pair is stored as given, without qualifying the native database it names.
func (s *Store) SelectFirstV1(ctx context.Context, expected IdentityV1, binding PairBindingV1) (ResultV1, error) {
	q := changeV1{op: "select_first"}
	if err := firstRequestV1(expected, &binding); err != nil {
		return ResultV1{}, localV1(q.op, "refused", err)
	}
	old, admitted, err := s.admitChangeV1(ctx, &q)
	if !admitted {
		return old, err
	}
	defer s.mu.Unlock()
	next, failure := s.prepareFirstV1(q.op, expected, &binding)
	if failure != nil {
		return old, failure
	}
	b, err := encodeV1(next)
	if err != nil {
		return old, localV1(q.op, "refused", err)
	}
	return s.applyV1(q.op, next, b)
}

// firstRequestV1 checks stored shapes, then the ordered generations of an initial pair.
func firstRequestV1(expected IdentityV1, binding *PairBindingV1) error {
	if !identityValidV1(expected) {
		return errShapeV1
	}
	c := wireV1{validating: true}
	c.pair(binding)
	if c.err != nil {
		return c.err
	}
	if binding.CurrentGeneration != 1 || binding.LagGeneration != 2 {
		return errShapeV1
	}
	return nil
}

// prepareFirstV1 matches the complete identity before the initial state and selects only the pair.
func (s *Store) prepareFirstV1(op string, expected IdentityV1, binding *PairBindingV1) (RecordV1, *ErrorV1) {
	v, err := decodeV1(s.image)
	if err != nil {
		return RecordV1{}, localV1(op, "integrity", err)
	}
	if v.Identity != expected {
		return RecordV1{}, localV1(op, "identity", errShapeV1)
	}
	if v.Sequence != 0 || v.Selector != 1 {
		return RecordV1{}, localV1(op, "refused", errShapeV1)
	}
	v.Selector, v.Selected, v.Retired, v.Intent = 2, binding, nil, nil
	return v, nil
}
