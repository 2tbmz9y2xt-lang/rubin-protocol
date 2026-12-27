import RubinFormal.PinnedSections

namespace RubinFormal.NativeRotationHistory.Checks

set_option maxRecDepth 8192
set_option maxHeartbeats 800000

private def main : Installation := ⟨.mainnet, 1⟩
private def testnet : Installation := ⟨.publicTestnet, 1⟩
private def localNet : Installation := ⟨.nonProduction 1, 1⟩
private def t2 : Digest := ⟨2 ^ 254 + 17, by decide⟩
private def t3 : Digest := ⟨2 ^ 255 + 2 ^ 254 + 17, by decide⟩
private def entry (id : Nat) : Rotation.SuiteEntry :=
  ⟨id, "suite-" ++ toString id, 32, 64, 1, "native-v1-raw-digest32"⟩
private def registry : Registry :=
  ⟨[Rotation.ML_DSA_87_ENTRY, entry 2, entry 3, entry 4], fun e =>
    match e.suiteId with
    | 1 => ⟨1, by decide⟩
    | 2 => t2
    | 3 => t3
    | 4 => ⟨4, by decide⟩
    | _ => ⟨239, by decide⟩⟩

private def p : Descriptor := ⟨1, 2, 100, 110, some 120, none⟩
private def q : Descriptor := ⟨2, 3, 120, 130, some 140, none⟩
private def z : Descriptor := ⟨3, 4, 140, 150, some 160, none⟩
private def pq := [p, q]
private def pqz := [p, q, z]
private def hashed := { p with digest := some t2 }

private def ask (hs : History) (h : Option Height := none) (work : List Observation := [])
    (site : Installation := main) (revision : Nat := 7) : Request :=
  let offer : List Offered := hs.map fun d =>
    ⟨d.oldId, d.newId, d.activation, d.cutoff, d.sunset.map some, d.digest⟩
  ⟨site, true, true, ⟨site.network, hs, revision⟩, some ⟨site.network, hs, revision⟩, offer, h, work⟩

private def start := attempt registry none
private def next (before : Result) := attempt registry before.owner
private def saved (hs : History) (m : Option Height) (site : Installation := main) : Option Retained :=
  some ⟨site, hs, m⟩
private def bound (hs : History) (site : Installation := main) : Result :=
  ⟨.admitted, [.bind hs], none, saved hs none site⟩
private def checked (hs : History) (h m : Height) (d : Option Descriptor) (create spend : List Nat)
    (writes : List Effect := []) (site : Installation := main) : Result :=
  ⟨.admitted, writes ++ [.validate h], some ⟨d, create, spend⟩, saved hs (some m) site⟩

private def usedAgain (actual : Result) (r : Request) (expected : Result) : Bool :=
  let subsequent := next actual { r with work := [] }
  let effects : List Effect := match r.validate with
    | none => []
    | some h => [Effect.validate h]
  decide (actual = expected ∧ subsequent = { expected with effects := effects })

private def twice (owner : Option Retained) (r : Request) (expected : Result) : Bool :=
  usedAgain (attempt registry owner r) r expected

private def refused (owner : Option Retained) (bad good : Request)
    (original : Option Retained) (expected : Result) : Bool :=
  let denied := attempt registry owner bad
  let retry := next denied good
  decide (denied.decision = .startupRefusal ∧ denied.effects = [] ∧ denied.selection = none ∧
    usedAgain retry good expected = true ∧ denied.owner = original)

private def empty := start (ask [])
example : empty = bound [] := by decide
private def zero := next empty (ask [] (some 0))
example : zero = checked [] 0 0 none [1] [1] := by decide
private def ibd := start (ask pq (some 0) [.ibd])
example : ibd = checked pq 0 0 none [1] [1] [.bind pq] := by decide
example : twice ibd.owner (ask pq (some 120) [.restart])
    (checked pq 120 120 (some q) [2,3] [2,3]) = true := by decide
private def pending := start (ask [p])
example : pending = bound [p] := by decide

private def early := start (ask [] (some 99))
example : early = checked [] 99 99 none [1] [1] [.bind []] := by decide
example : twice early.owner (ask pq (some 100) [.tip 99])
    (checked pq 100 100 (some p) [1,2] [1,2] [.bind pq]) = true := by decide
private def cutoff := start (ask [p] (some 119))
example : cutoff = checked [p] 119 119 (some p) [2] [1,2] [.bind [p]] := by decide
private def extended := next cutoff (ask pq (some 120))
example : extended = checked pq 120 120 (some q) [2,3] [2,3] [.bind pq] := by decide
private def peak := next extended (ask pq (some 140))
example : peak = checked pq 140 140 (some q) [3] [3] := by decide
private def reopened := next peak (ask pq none [.restart])
example : reopened = ⟨.admitted, [], none, saved pq (some 140)⟩ := by decide
example : twice reopened.owner (ask pq (some 100))
    (checked pq 100 140 (some p) [1,2] [1,2]) = true := by decide

private def replay (previous : Result) (h : Height) := next previous (ask pq (some h))
private def below := replay peak 99
example : below = checked pq 99 140 none [1] [1] := by decide
private def atCutoff := replay below 110
example : atCutoff = checked pq 110 140 (some p) [2] [1,2] := by decide
private def first := replay atCutoff 100
example : first = checked pq 100 140 (some p) [1,2] [1,2] := by decide
private def beforeCutoff := replay first 109
example : beforeCutoff = checked pq 109 140 (some p) [1,2] [1,2] := by decide
private def finalSpend := replay beforeCutoff 119
example : finalSpend = checked pq 119 140 (some p) [2] [1,2] := by decide
private def handover := replay finalSpend 120
example : handover = checked pq 120 140 (some q) [2,3] [2,3] := by decide
private def beforeSecond := replay handover 129
example : beforeSecond = checked pq 129 140 (some q) [2,3] [2,3] := by decide
private def second := replay beforeSecond 130
example : second = checked pq 130 140 (some q) [3] [2,3] := by decide
private def beforeSunset := replay second 139
example : beforeSunset = checked pq 139 140 (some q) [3] [2,3] := by decide
example : twice beforeSunset.owner (ask pq (some 140))
    (checked pq 140 140 (some q) [3] [3]) = true := by decide

private def ready := start (ask pq (some 139))
example : ready = checked pq 139 139 (some q) [3] [2,3] [.bind pq] := by decide
private def third := next ready (ask pqz (some 140))
example : third = checked pqz 140 140 (some z) [3,4] [3,4] [.bind pqz] := by decide
example : twice third.owner (ask pqz (some 139))
    (checked pqz 139 140 (some q) [3] [2,3]) = true := by decide

private def beforeHigh : Height := 18446744073709551612
private def highStart : Height := 18446744073709551613
private def highCutoff : Height := 18446744073709551614
private def highEnd : Height := 18446744073709551615
private def high : Descriptor := ⟨1, 239, highStart, highCutoff, some highEnd, none⟩
private def upper := attempt { registry with entries := List.append registry.entries [entry 239] }
private def installed := upper none (ask [high])
example : installed = bound [high] := by decide
private def preceding := upper installed.owner (ask [high] (some beforeHigh))
example : preceding = checked [high] beforeHigh beforeHigh none [1] [1] := by decide
private def opened := upper preceding.owner (ask [high] (some highStart))
example : opened = checked [high] highStart highStart (some high) [1,239] [1,239] := by decide
private def narrowed := upper opened.owner (ask [high] (some highCutoff))
example : narrowed = checked [high] highCutoff highCutoff (some high) [239] [1,239] := by decide
private def lastHeight := upper narrowed.owner (ask [high] (some highEnd))
example : lastHeight = checked [high] highEnd highEnd (some high) [239] [239] := by decide
private def highReplay := upper lastHeight.owner (ask [high] (some highStart))
example : highReplay = checked [high] highStart highEnd (some high) [1,239] [1,239] := by decide
example : upper highReplay.owner (ask [high] (some highStart)) =
    checked [high] highStart highEnd (some high) [1,239] [1,239] := by decide
private def retainedHeight (r : Result) : Option Nat := (r.owner.bind Retained.validated).map Fin.val
example : retainedHeight preceding = some 18446744073709551612 := by decide
example : retainedHeight opened = some 18446744073709551613 := by decide
example : retainedHeight narrowed = some 18446744073709551614 := by decide
example : retainedHeight lastHeight = some 18446744073709551615 := by decide
example : retainedHeight highReplay = some 18446744073709551615 := by decide

private def later := { q with activation := 125 }
private def gap := [p, later]
private def gapStart := start (ask gap (some 120))
example : gapStart = checked gap 120 120 (some p) [2] [2] [.bind gap] := by decide
private def gapEnd := next gapStart (ask gap (some 124))
example : gapEnd = checked gap 124 124 (some p) [2] [2] := by decide
example : twice gapEnd.owner (ask gap (some 125))
    (checked gap 125 125 (some later) [2,3] [2,3]) = true := by decide
private def indefinite : Descriptor := { p with sunset := (none : Option Height) }
private def onLocal := ask [indefinite] (some 140) [] localNet
private def localSpend := checked [indefinite] 140 140 (some indefinite) [2] [1,2]
  [.bind [indefinite]] localNet
example : twice none onLocal localSpend = true := by decide
private def publicBind := start (ask [hashed] none [] testnet)
example : publicBind = bound [hashed] testnet := by decide
example : twice publicBind.owner (ask [hashed] (some 100) [.restart] testnet)
    (checked [hashed] 100 100 (some hashed) [1,2] [1,2] [] testnet) = true := by decide

private def genesis := { p with activation := 0 }
private def atZero := ask [genesis] (some 0)
private def fromZero := checked [genesis] 0 0 (some genesis) [1,2] [1,2] [.bind [genesis]]
example : twice none atZero fromZero = true := by decide
example : twice empty.owner atZero fromZero = true := by decide
private def oldRelease := start (ask [hashed] (some 99))
example : oldRelease = checked [hashed] 99 99 none [1] [1] [.bind [hashed]] := by decide
example : twice oldRelease.owner (ask [hashed] (some 100) [] main 8)
    (checked [hashed] 100 100 (some hashed) [1,2] [1,2]) = true := by decide

private def p99 := start (ask [p] (some 99))
example : p99 = checked [p] 99 99 none [1] [1] [.bind [p]] := by decide
private def intact := ask [p] (some 99)
private def restored := checked [p] 99 99 none [1] [1]
private def emptyReplay := ask [] (some 0)
private def stillZero := checked [] 0 0 none [1] [1]

private def unavailable (prior : Result) (good : Request) (expected : Result)
    (history boundary : Bool) : Bool :=
  let bad := { good with historyReadable := history, boundaryReadable := boundary }
  let denied := next prior bad
  let repeated := next denied bad
  let retry := next repeated good
  decide (denied.decision = .startupRefusal ∧ denied.effects = [] ∧ denied.selection = none ∧
    repeated.decision = .startupRefusal ∧ repeated.effects = [] ∧ repeated.selection = none ∧
    usedAgain retry good expected = true ∧ denied.owner = expected.owner ∧ repeated.owner = expected.owner)

example : unavailable p99 intact restored false true = true := by decide
example : unavailable p99 intact restored true false = true := by decide
example : unavailable p99 intact restored false false = true := by decide
example : unavailable zero emptyReplay stillZero false true = true := by decide
example : unavailable zero emptyReplay stillZero true false = true := by decide
example : unavailable zero emptyReplay stillZero false false = true := by decide
example : refused zero.owner atZero emptyReplay (saved [] (some 0)) stillZero = true := by decide

private def refuseAt99 (r : Request) :=
  refused p99.owner r { intact with work := r.work } (saved [p] (some 99)) restored
private def otherRelease := { ask [p] (some 99) [] testnet with installation := main }
example : refuseAt99 otherRelease = true := by decide
example : refuseAt99 { intact with installation := ⟨.mainnet, 2⟩ } = true := by decide
example : refuseAt99 (ask [p] (some 99) [] testnet) = true := by decide
example : refuseAt99 { intact with approval := none } = true := by decide
example : refuseAt99 { intact with release := ⟨.mainnet, [p], 8⟩ } = true := by decide
private def longer := ask pq (some 99)
example : refuseAt99 { longer with approval := some ⟨.mainnet, [p], 7⟩ } = true := by decide
example : refuseAt99 { intact with offer := longer.offer } = true := by decide
example : refuseAt99 { intact with approval := some ⟨.publicTestnet, [p], 7⟩ } = true := by decide
private def refuseFresh (r : Request) (site : Installation := main) :=
  refused none r (ask [p] (some 100) [] site) none
    (checked [p] 100 100 (some p) [1,2] [1,2] [.bind [p]] site)
example : refuseFresh { ask [p] (some 100) with approval := none } = true := by decide

private def pq99 := start (ask pq (some 99))
example : pq99 = checked pq 99 99 none [1] [1] [.bind pq] := by decide
private def edited := { p with cutoff := 111 }
private def replaced (hs : History) (work : List Observation) :=
  refused pq99.owner (ask hs (some 99) work) longer (saved pq (some 99))
    (checked pq 99 99 none [1] [1])
example : replaced [p] [.restart] = true := by decide
example : replaced [] [.reindex] = true := by decide
example : replaced [edited, q] [.restart] = true := by decide
example : replaced [hashed, q] [.reindex] = true := by decide
example : replaced [q, p] [.restart] = true := by decide
example : refused pending.owner (ask [edited]) (ask [p]) (saved [p] none)
    ⟨.admitted, [], none, saved [p] none⟩ = true := by decide

private def shifted := { q with activation := 121 }
private def shiftedOffer := [p, shifted]
private def keepSecond (work : List Observation) :=
  refused pq99.owner (ask shiftedOffer (some 120) work) (ask pq (some 120) work)
    (saved pq (some 99)) (checked pq 120 120 (some q) [2,3] [2,3])
example : keepSecond [] = true := by decide
example : keepSecond [.blank] = true := by decide
private def freshShift := start (ask shiftedOffer (some 120))
example : freshShift = checked shiftedOffer 120 120 (some p) [2] [2] [.bind shiftedOffer] := by decide
example : twice freshShift.owner (ask shiftedOffer (some 121))
    (checked shiftedOffer 121 121 (some shifted) [2,3] [2,3]) = true := by decide

private def invalid (d : Descriptor) := refuseFresh (ask [d] (some 100))
example : invalid { p with newId := 1 } = true := by decide
example : invalid { p with oldId := 3 } = true := by decide
example : invalid { p with newId := 5 } = true := by decide
example : invalid { p with newId := 0 } = true := by decide
example : invalid { p with newId := 240 } = true := by decide
example : invalid { p with newId := 254 } = true := by decide
example : invalid { p with newId := 255 } = true := by decide
example : invalid { p with cutoff := 100 } = true := by decide
example : invalid { p with sunset := some 110 } = true := by decide
example : invalid { p with digest := some t3 } = true := by decide
example : invalid indefinite = true := by decide
example : refuseFresh (ask [indefinite] (some 100) [] testnet) testnet = true := by decide
example : usedAgain (start { onLocal with offer := [⟨1,2,100,110,some none,none⟩] })
    onLocal localSpend = true := by decide
example : usedAgain (start { onLocal with offer := [⟨1,2,100,110,some (some 0),none⟩] })
    onLocal localSpend = true := by decide

private def hashedQ := { q with digest := some t3 }
private def hashedPair := [p, hashedQ]
private def rightHash := ask hashedPair (some 120)
private def acceptedHash := checked hashedPair 120 120 (some hashedQ) [2,3] [2,3] [.bind hashedPair]
example : twice p99.owner rightHash acceptedHash = true := by decide
example : refused p99.owner (ask [p, { q with digest := some t2 }] (some 120))
    rightHash (saved [p] (some 99)) acceptedHash = true := by decide

private def broken := { q with oldId := 4 }
private def invalidList (hs : History) := refuseFresh (ask hs (some 120))
example : invalidList [p, { q with activation := 119 }] = true := by decide
example : invalidList [p, { q with activation := 100 }] = true := by decide
example : invalidList [p, broken] = true := by decide
example : refuseFresh (ask [indefinite, q] (some 120) [] localNet) localNet = true := by decide
example : invalidList [p, q, { z with newId := 1 }] = true := by decide
example : twice none (ask pq (some 120) [] localNet)
    (checked pq 120 120 (some q) [2,3] [2,3] [.bind pq] localNet) = true := by decide
example : twice none (ask pqz (some 120))
    (checked pqz 120 120 (some q) [2,3] [2,3] [.bind pqz]) = true := by decide
example : refuseAt99 (ask [p, broken] (some 120)) = true := by decide

private def through (h : Height) := start (ask [] (some h))
private def tooLate (h : Height) (hs : History) :=
  refused (through h).owner (ask hs (some h)) (ask [] (some h))
    (saved [] (some h)) (checked [] h h none [1] [1])
example : through 100 = checked [] 100 100 none [1] [1] [.bind []] := by decide
example : through 110 = checked [] 110 110 none [1] [1] [.bind []] := by decide
example : through 120 = checked [] 120 120 none [1] [1] [.bind []] := by decide
example : tooLate 100 [p] = true := by decide
example : tooLate 110 [p] = true := by decide
example : tooLate 120 [p] = true := by decide
example : tooLate 100 pq = true := by decide
private def sunset := start (ask [p] (some 120))
example : sunset = checked [p] 120 120 (some p) [2] [2] [.bind [p]] := by decide
example : refused sunset.owner (ask pq (some 120)) (ask [p] (some 120))
    (saved [p] (some 120)) (checked [p] 120 120 (some p) [2] [2]) = true := by decide

private def lowerTip (previous : Result) (work : List Observation) :=
  refused previous.owner (ask [p] (some 100) (work ++ [.tip 99])) (ask [] (some 99) [.tip 99])
    (saved [] (some 100)) (checked [] 99 100 none [1] [1])
example : lowerTip (through 100) [.disconnect 99] = true := by decide
example : lowerTip (through 100) [.reorg 99] = true := by decide
example : lowerTip (through 100) [.restart] = true := by decide
example : lowerTip (through 100) [.prune] = true := by decide
private def reindexed := next (through 100) (ask [] (some 99) [.reindex, .tip 99])
example : reindexed = checked [] 99 100 none [1] [1] := by decide
example : lowerTip reindexed [.reindex] = true := by decide
example : lowerTip (through 100) [.blank] = true := by decide
private def combined := next (through 100)
  (ask [] (some 99) [.disconnect 99, .reorg 99, .restart, .prune, .reindex])
example : combined = checked [] 99 100 none [1] [1] := by decide
example : lowerTip combined [.blank] = true := by decide

private def onTime (event : Observation) := twice early.owner (ask [p] (some 100) [.tip 99, event])
  (checked [p] 100 100 (some p) [1,2] [1,2] [.bind [p]])
example : onTime (.advertise 150) = true := by decide
example : onTime (.download 150) = true := by decide
private def historical := next peak (ask pq (some 99) [.restart])
example : historical = checked pq 99 140 none [1] [1] := by decide
example : refused historical.owner (ask pqz (some 140)) (ask pq (some 120))
    (saved pq (some 140)) (checked pq 120 140 (some q) [2,3] [2,3]) = true := by decide
example : refuseAt99 { ask [p, broken] (some 99) [.blank] testnet with
    installation := main, boundaryReadable := false } = true := by decide

end RubinFormal.NativeRotationHistory.Checks
