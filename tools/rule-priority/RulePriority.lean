/-!
# Rule priority on a Firewalla box

A model of the order in which the box's filter chains decide a forwarded flow, and of the code
that picks the chain for each rule, read from:

* `control/iptables_common.sh`: `FW_FORWARD` jumps to `FW_FIREWALL_HI`, `FW_FIREWALL` and
  `FW_FIREWALL_LO`, in that order. Each of these walks the DEV, DEV_G, NET, NET_G and GLOBAL
  levels, an ALLOW chain then a BLOCK chain at each level. The first chain that marks the packet
  decides it.
* `alarm/Policy.js` `getSeq`: the band. An explicit `seq` wins. A security block or Active Protect
  rule goes HI, an inbound allow or inbound firewall rule goes LO, and everything else is regular.
* `alarm/PolicyManager2.js` `_applyRules`, with the `fwScope` defaults in `control/Block.js`: the
  level. It is set by who the rule applies to, raised to the rule's target when that target is a
  local device, group or network.

Left out: traffic FW_FORWARD accepts before the walk (replies, multicast and broadcast, the
gateway, the fast path), the isolation chains between the levels, rule groups, QoS and routing,
rules that dnsmasq enforces (they have their own `-high` order), and how a rule matches a packet
(ipsets).
A rule here either matches a flow at some level or does not.

`lean --run RulePriority.lean` checks every theorem below, then prints the test vectors that
`check.js` runs against the JavaScript. The rule-priority workflow runs it on every pull request
that touches those files: a change to the box's rule order changes this model in the same PR.
-/

namespace RulePriority

/-! ## The chain walk -/

inductive Band where
  | hi | reg | lo
  deriving DecidableEq, Repr

inductive Level where
  | dev | devG | net | netG | global
  deriving DecidableEq, Repr

inductive Action where
  | allow | block
  deriving DecidableEq, Repr

def Band.rank : Band → Nat
  | .hi => 0 | .reg => 1 | .lo => 2

def Level.rank : Level → Nat
  | .dev => 0 | .devG => 1 | .net => 2 | .netG => 3 | .global => 4

def Action.rank : Action → Nat
  | .allow => 0 | .block => 1

/-- One filter chain, such as `FW_FIREWALL_DEV_G_BLOCK_HI`. -/
structure Slot where
  band : Band
  level : Level
  action : Action
  deriving DecidableEq, Repr

/-- The chain's position in the walk: band first, then level, then allow before block. -/
def Slot.rank (s : Slot) : Nat := s.band.rank * 10 + s.level.rank * 2 + s.action.rank

/-- Every chain, in the order the box walks them. -/
def walkOrder : List Slot :=
  [Band.hi, .reg, .lo].flatMap fun b =>
  [Level.dev, .devG, .net, .netG, .global].flatMap fun l =>
  [Action.allow, .block].map fun a => ⟨b, l, a⟩

def Level.chain : Level → String
  | .dev => "DEV" | .devG => "DEV_G" | .net => "NET" | .netG => "NET_G" | .global => "GLOBAL"

def Slot.chain (s : Slot) : String :=
  "FW_FIREWALL_" ++ s.level.chain
    ++ (match s.action with | .allow => "_ALLOW" | .block => "_BLOCK")
    ++ (match s.band with | .hi => "_HI" | .reg => "" | .lo => "_LO")

/-- A rule as the walk sees it: its band and action, and the level at which it matches a flow
(`none` when it does not match). -/
structure Rule (Flow : Type) where
  band : Band
  action : Action
  level : Flow → Option Level

variable {Flow : Type}

def Rule.slot (r : Rule Flow) (f : Flow) : Option Slot :=
  (r.level f).map fun l => ⟨r.band, l, r.action⟩

/-- Some rule puts a match for `f` in chain `s`. -/
def hit (rules : List (Rule Flow)) (f : Flow) (s : Slot) : Bool :=
  rules.any fun r => decide (r.slot f = some s)

/-- What the box does with the flow: the action of the first chain with a match. `none` means no
rule matched and the flow goes on to the default. -/
def verdict (rules : List (Rule Flow)) (f : Flow) : Option Action :=
  (walkOrder.find? (hit rules f)).map (·.action)

/-! ## Facts about the walk -/

theorem mem_walkOrder (s : Slot) : s ∈ walkOrder := by
  rcases s with ⟨b, l, a⟩
  cases b <;> cases l <;> cases a <;> decide

theorem walkOrder_sorted : walkOrder.Pairwise (fun s t => s.rank < t.rank) := by
  decide

theorem Band.rank_inj {a b : Band} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> first | rfl | simp [Band.rank] at h

theorem Level.rank_inj {a b : Level} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> first | rfl | simp [Level.rank] at h

theorem Action.rank_inj {a b : Action} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> first | rfl | simp [Action.rank] at h

theorem Level.rank_lt (l : Level) : l.rank < 5 := by cases l <;> decide
theorem Action.rank_lt (a : Action) : a.rank < 2 := by cases a <;> decide

theorem Slot.rank_inj {s t : Slot} (h : s.rank = t.rank) : s = t := by
  rcases s with ⟨b1, l1, a1⟩
  rcases t with ⟨b2, l2, a2⟩
  simp only [Slot.rank] at h
  have := l1.rank_lt; have := l2.rank_lt; have := a1.rank_lt; have := a2.rank_lt
  have hb : b1.rank = b2.rank := by omega
  have hl : l1.rank = l2.rank := by omega
  have ha : a1.rank = a2.rank := by omega
  rw [Band.rank_inj hb, Level.rank_inj hl, Action.rank_inj ha]

/-- `find?` on a list sorted by `r` returns an element of least `r` among those that pass. -/
theorem find?_min {α : Type} (r : α → Nat) (p : α → Bool) :
    ∀ (l : List α), l.Pairwise (fun x y => r x < r y) →
      ∀ x, l.find? p = some x → ∀ y ∈ l, p y = true → r x ≤ r y := by
  intro l
  induction l with
  | nil => intro _ x h; simp at h
  | cons a t ih =>
    intro hs x h y hy hpy
    rw [List.pairwise_cons] at hs
    by_cases hpa : p a = true
    · simp [List.find?, hpa] at h
      subst h
      rcases List.mem_cons.mp hy with h1 | h1
      · subst h1; exact Nat.le_refl _
      · exact Nat.le_of_lt (hs.1 y h1)
    · simp [List.find?, hpa] at h
      rcases List.mem_cons.mp hy with h1 | h1
      · subst h1; exact absurd hpy hpa
      · exact ih hs.2 x h y h1 hpy

/-- The walk's answer is the action of the earliest chain with a match. -/
theorem verdict_of_min (rules : List (Rule Flow)) (f : Flow) (s : Slot)
    (hs : hit rules f s = true) (hmin : ∀ t, hit rules f t = true → s.rank ≤ t.rank) :
    verdict rules f = some s.action := by
  unfold verdict
  cases h : walkOrder.find? (hit rules f) with
  | none =>
    rw [List.find?_eq_none] at h
    exact absurd hs (h s (mem_walkOrder s))
  | some x =>
    have h1 := find?_min Slot.rank (hit rules f) walkOrder walkOrder_sorted x h s
      (mem_walkOrder s) hs
    have h2 := hmin x (List.find?_some h)
    have : x = s := Slot.rank_inj (Nat.le_antisymm h1 h2)
    simp [this]

theorem min_of_verdict (rules : List (Rule Flow)) (f : Flow) (a : Action)
    (h : verdict rules f = some a) :
    ∃ s, hit rules f s = true ∧ (∀ t, hit rules f t = true → s.rank ≤ t.rank) ∧ s.action = a := by
  unfold verdict at h
  cases hf : walkOrder.find? (hit rules f) with
  | none => simp [hf] at h
  | some x =>
    simp [hf] at h
    exact ⟨x, List.find?_some hf,
      fun t ht => find?_min Slot.rank _ walkOrder walkOrder_sorted x hf t (mem_walkOrder t) ht, h⟩

theorem verdict_isSome (rules : List (Rule Flow)) (f : Flow) (s : Slot)
    (hs : hit rules f s = true) : ∃ a, verdict rules f = some a := by
  unfold verdict
  cases h : walkOrder.find? (hit rules f) with
  | none =>
    rw [List.find?_eq_none] at h
    exact absurd hs (h s (mem_walkOrder s))
  | some x => exact ⟨x.action, rfl⟩

theorem hit_cons (r : Rule Flow) (rules : List (Rule Flow)) (f : Flow) (s : Slot) :
    hit (r :: rules) f s = (decide (r.slot f = some s) || hit rules f s) := by
  simp [hit, List.any_cons]

theorem Rule.slot_eq {r : Rule Flow} {f : Flow} {s : Slot} (h : r.slot f = some s) :
    s.band = r.band ∧ s.action = r.action ∧ r.level f = some s.level := by
  unfold Rule.slot at h
  cases hl : r.level f with
  | none => simp [hl] at h
  | some l => simp [hl] at h; subst h; exact ⟨rfl, rfl, rfl⟩

theorem exists_of_hit {rules : List (Rule Flow)} {f : Flow} {s : Slot}
    (h : hit rules f s = true) : ∃ q ∈ rules, q.slot f = some s := by
  simpa [hit, List.any_eq_true] using h

theorem hit_of_mem {rules : List (Rule Flow)} {f : Flow} {r : Rule Flow} {l : Level}
    (hr : r ∈ rules) (hl : r.level f = some l) : hit rules f ⟨r.band, l, r.action⟩ = true := by
  simp only [hit, List.any_eq_true, decide_eq_true_eq]
  exact ⟨r, hr, by simp [Rule.slot, hl]⟩

/-- Adding a rule changes the answer only to that rule's own action. -/
theorem verdict_cons (r : Rule Flow) (rules : List (Rule Flow)) (f : Flow) (a : Action)
    (h : verdict (r :: rules) f = some a) :
    verdict rules f = some a ∨ ∃ s, r.slot f = some s ∧ s.action = a := by
  obtain ⟨s, hs, hmin, hact⟩ := min_of_verdict _ f a h
  rw [hit_cons] at hs
  by_cases hr : r.slot f = some s
  · exact Or.inr ⟨s, hr, hact⟩
  · left
    have hs' : hit rules f s = true := by simpa [hr] using hs
    rw [← hact]
    exact verdict_of_min rules f s hs' fun t ht => hmin t (by rw [hit_cons]; simp [ht])

/-! ## What the walk guarantees

These hold for any set of rules and any flow. -/

/-- The order rules were created in, or sit in their chains, does not change the answer. -/
theorem order_does_not_matter {rules rules' : List (Rule Flow)} (hp : rules.Perm rules')
    (f : Flow) : verdict rules f = verdict rules' f := by
  have : hit rules f = hit rules' f := by
    funext s
    apply Bool.eq_iff_iff.mpr
    simp only [hit, List.any_eq_true]
    exact ⟨fun ⟨x, hx, h⟩ => ⟨x, hp.mem_iff.mp hx, h⟩,
      fun ⟨x, hx, h⟩ => ⟨x, hp.mem_iff.mpr hx, h⟩⟩
  unfold verdict
  rw [this]

/-- Adding a block rule never lets through a flow that was blocked. -/
theorem adding_block_keeps_blocked (r : Rule Flow) (rules : List (Rule Flow)) (f : Flow)
    (hr : r.action = .block) (h : verdict rules f = some .block) :
    verdict (r :: rules) f = some .block := by
  obtain ⟨s, hs, -, -⟩ := min_of_verdict rules f .block h
  obtain ⟨a, ha⟩ := verdict_isSome (r :: rules) f s (by rw [hit_cons]; simp [hs])
  rcases verdict_cons r rules f a ha with h' | ⟨t, ht, hta⟩
  · rw [h] at h'; rw [ha, h']
  · rw [ha, ← hta, (Rule.slot_eq ht).2.1, hr]

/-- Adding an allow rule never blocks a flow that was allowed. -/
theorem adding_allow_keeps_allowed (r : Rule Flow) (rules : List (Rule Flow)) (f : Flow)
    (hr : r.action = .allow) (h : verdict rules f = some .allow) :
    verdict (r :: rules) f = some .allow := by
  obtain ⟨s, hs, -, -⟩ := min_of_verdict rules f .allow h
  obtain ⟨a, ha⟩ := verdict_isSome (r :: rules) f s (by rw [hit_cons]; simp [hs])
  rcases verdict_cons r rules f a ha with h' | ⟨t, ht, hta⟩
  · rw [h] at h'; rw [ha, h']
  · rw [ha, ← hta, (Rule.slot_eq ht).2.1, hr]

/-- A HI rule beats every regular and LO rule, however specific: if one matches and every HI rule
that matches is a block, the flow is blocked. A device-level regular allow cannot open a security
block. -/
theorem hi_block_wins (rules : List (Rule Flow)) (f : Flow) (r : Rule Flow) (l : Level)
    (hr : r ∈ rules) (hb : r.band = .hi) (hl : r.level f = some l)
    (hno : ∀ q ∈ rules, q.band = .hi → (q.level f).isSome → q.action = .block) :
    verdict rules f = some .block := by
  have hhit := hit_of_mem hr hl
  obtain ⟨a, hv⟩ := verdict_isSome rules f _ hhit
  obtain ⟨s, hs, hmin, hact⟩ := min_of_verdict rules f a hv
  have hle := hmin _ hhit
  obtain ⟨q, hq, hqs⟩ := exists_of_hit hs
  obtain ⟨hband, haction, hlevel⟩ := Rule.slot_eq hqs
  -- the winner sits before every regular chain, so it is in the HI band
  have hsb : s.band = .hi := by
    have := l.rank_lt; have := Action.rank_lt r.action
    simp only [Slot.rank, hb] at hle
    cases hsb : s.band
    · rfl
    · simp [hsb, Band.rank] at hle; omega
    · simp [hsb, Band.rank] at hle; omega
  have hqa := hno q hq (hband ▸ hsb) (by simp [hlevel])
  rw [hv, ← hact, haction, hqa]

/-- With no HI rule matching, a regular allow on the device wins over every regular block on its
groups, networks or the whole box. -/
theorem device_allow_wins (rules : List (Rule Flow)) (f : Flow) (r : Rule Flow)
    (hr : r ∈ rules) (hb : r.band = .reg) (ha : r.action = .allow) (hl : r.level f = some .dev)
    (hnohi : ∀ q ∈ rules, (q.level f).isSome → q.band ≠ .hi) :
    verdict rules f = some .allow := by
  have hhit := hit_of_mem hr hl
  obtain ⟨a, hv⟩ := verdict_isSome rules f _ hhit
  obtain ⟨s, hs, hmin, hact⟩ := min_of_verdict rules f a hv
  have hle := hmin _ hhit
  obtain ⟨q, hq, hqs⟩ := exists_of_hit hs
  obtain ⟨hband, -, hlevel⟩ := Rule.slot_eq hqs
  have hnot : s.band ≠ .hi := hband ▸ hnohi q hq (by simp [hlevel])
  have hge : 10 ≤ s.rank := by
    simp only [Slot.rank]
    cases hsb : s.band
    · exact absurd hsb hnot
    · simp [Band.rank]; omega
    · simp [Band.rank]; omega
  have hle' : s.rank ≤ 10 := by simpa [Slot.rank, hb, ha, Band.rank, Level.rank, Action.rank] using hle
  have : s = ⟨r.band, .dev, r.action⟩ := by
    apply Slot.rank_inj
    simp only [Slot.rank, hb, ha, Band.rank, Level.rank, Action.rank] at *
    omega
  rw [hv, ← hact, this, ha]

/-! ## Where a rule lands -/

/-- What a rule's `tag` names: a group (`tag:`), a user (`userTag:`), a device type
(`deviceTag:`) or an SSID (`ssidTag:`). -/
inductive TagKind where
  | group | user | deviceType | ssid
  deriving DecidableEq, Repr

/-- Who a rule applies to: devices (`scope`; `guids` land in the same chains), a tag, a network
(`tag` with `intf:`), or no one named, meaning the whole box. -/
inductive ApplyTo where
  | devices | tag (k : TagKind) | network | box
  deriving DecidableEq, Repr

/-- The rule's `type`: a local device, group or network, or anything else (`category` stands for
the rest). -/
inductive Target where
  | device | group | network | other
  deriving DecidableEq, Repr

/-- How a tag rule reaches the flow's device: the device carries the tag itself, or only its network
does (`c_tag_<uid>_net_set`; a network can carry a tag of any kind). -/
inductive Via where
  | member | network
  deriving DecidableEq, Repr

/-- `_applyRules`, with the `fwScope` defaults in `control/Block.js`: the level the rule is
enforced at for a device it applies to. -/
def placement : ApplyTo → Target → Via → Level
  | .devices, _, _ => .dev
  | .tag _, .device, _ => .dev
  | .tag _, _, .member => .devG
  | .tag _, _, .network => .netG
  | .network, .device, _ => .dev
  | .network, .group, _ => .devG
  | .network, _, _ => .net
  | .box, .device, _ => .dev
  | .box, .group, _ => .devG
  | .box, .network, _ => .net
  | .box, .other, _ => .global

def applyLevel : ApplyTo → Via → Level
  | .devices, _ => .dev
  | .tag _, .member => .devG
  | .tag _, .network => .netG
  | .network, _ => .net
  | .box, _ => .global

def Target.level : Target → Level
  | .device => .dev | .group => .devG | .network => .net | .other => .global

def moreSpecific (a b : Level) : Level := if a.rank ≤ b.rank then a else b

/-- A rule lands at the more specific of who it applies to and its target, with one exception: a
tag rule whose target is a group or a network, for a device that is covered because its network
is in the group. That rule stays in NET_G, after the network's own rules. -/
theorem placement_most_specific (a : ApplyTo) (t : Target) (v : Via) :
    placement a t v = moreSpecific (applyLevel a v) t.level ∨
      ((∃ k, a = .tag k) ∧ v = .network ∧ (t = .group ∨ t = .network)) := by
  cases a <;> cases t <;> cases v <;>
    simp [placement, applyLevel, moreSpecific, Target.level, Level.rank]

/-- What sets the band when a rule has no `seq`: `isSecurityBlockPolicy` or
`isActiveProtectRule` (security), or neither (plain). Inbound rules, which go LO, are left out
because the alarm match skips them. -/
inductive Kind where
  | plain | security
  deriving DecidableEq, Repr

/-- `Policy.getSeq`. -/
def getSeq (seq : Option Band) : Kind → Band
  | .security => seq.getD .hi
  | .plain => seq.getD .reg

/-- The fields of a rule that decide its chain. -/
structure Spec where
  seq : Option Band
  kind : Kind
  applyTo : ApplyTo
  target : Target
  action : Action
  deriving DecidableEq, Repr

def Spec.enforced (r : Spec) (v : Via) : Slot :=
  ⟨getSeq r.seq r.kind, placement r.applyTo r.target v, r.action⟩

/-- `check.js` puts a difference in alarm matching down to its cause by rewriting the pair in ways that
leave the walk alone. Giving a rule the explicit `seq` of its band keeps it there... -/
theorem getSeq_explicit (seq : Option Band) (k : Kind) : getSeq (some (getSeq seq k)) k = getSeq seq k := by
  cases seq <;> cases k <;> rfl

/-- ...and every kind of tag is placed alike. -/
theorem placement_tag_kind (k k' : TagKind) (t : Target) (v : Via) :
    placement (.tag k) t v = placement (.tag k') t v := by
  cases t <;> cases v <;> rfl

/-! ## The alarm comparator

`PolicyManager2.match` sorts the rules that match an alarm with `Policy.priorityCompare` and
mutes the alarm when the first one is a block. This is that comparator, read from the code. The
theorems below are the differences from the walk that `known-issues.json` lists; a fix removes
them together with their entries. -/

def cmpScopeLevel : ApplyTo → Nat
  | .devices => 1
  | .tag .group => 2
  | .tag _ => 4   -- only a `tag:` prefix counts; `userTag:`, `deviceTag:`, `ssidTag:` fall through
  | .network => 3
  | .box => 4

def cmpTargetLevel : Target → Nat
  | .device => 1 | .group => 2 | .network => 3 | .other => 4

/-- `priorityCompare` reads `this.seq || RULE_SEQ_REG`, not `getSeq()`. -/
def Spec.cmpRank (r : Spec) : Nat :=
  (r.seq.getD .reg).rank * 10 + min (cmpScopeLevel r.applyTo) (cmpTargetLevel r.target) * 2
    + r.action.rank

/-- A security block with no `seq` sits in the HI band, but the comparator ranks it as regular, so
a device's regular allow sorts ahead of it. -/
theorem cmp_misses_security_band :
    let block : Spec := ⟨none, .security, .box, .other, .block⟩
    let allow : Spec := ⟨none, .plain, .devices, .other, .allow⟩
    (block.enforced .member).rank < (allow.enforced .member).rank ∧
      allow.cmpRank < block.cmpRank := by decide

/-- A group rule that reaches a device through its network is enforced after the network's rules
(NET_G), but the comparator ranks it before them. -/
theorem cmp_misses_net_group :
    let allow : Spec := ⟨none, .plain, .tag .group, .other, .allow⟩
    let block : Spec := ⟨none, .plain, .network, .other, .block⟩
    (block.enforced .network).rank < (allow.enforced .network).rank ∧
      allow.cmpRank < block.cmpRank := by decide

/-- A user, device-type or SSID tag rule is enforced at DEV_G, but the comparator ranks it as
box-wide, after the network's rules. -/
theorem cmp_misses_user_tag :
    let allow : Spec := ⟨none, .plain, .tag .user, .other, .allow⟩
    let block : Spec := ⟨none, .plain, .network, .other, .block⟩
    (allow.enforced .member).rank < (block.enforced .member).rank ∧
      block.cmpRank < allow.cmpRank := by decide

/-! ## Test vectors for check.js -/

def TagKind.js : TagKind → String
  | .group => "tag" | .user => "userTag" | .deviceType => "deviceTag" | .ssid => "ssidTag"

def ApplyTo.js : ApplyTo → String
  | .devices => "devices" | .tag k => "tag:" ++ k.js | .network => "network" | .box => "box"

def Target.js : Target → String
  | .device => "device" | .group => "tag" | .network => "network" | .other => "category"

def Via.js : Via → String
  | .member => "member" | .network => "network"

def q (s : String) : String := "\"" ++ s ++ "\""

def Spec.js (r : Spec) : String :=
  "{\"seq\":" ++ (match r.seq with | none => "null" | some b => q (Band.chainSuffix b)) ++
  ",\"kind\":" ++ q (match r.kind with | .plain => "plain" | .security => "security") ++
  ",\"applyTo\":" ++ q r.applyTo.js ++ ",\"type\":" ++ q r.target.js ++
  ",\"action\":" ++ q (match r.action with | .allow => "allow" | .block => "block") ++ "}"
where
  Band.chainSuffix : Band → String
    | .hi => "HI" | .reg => "REG" | .lo => "LO"

def allApplyTo : List ApplyTo :=
  [.devices, .tag .group, .tag .user, .tag .deviceType, .tag .ssid, .network, .box]
def allTargets : List Target := [.device, .group, .network, .other]

def specs : List Spec :=
  [none, some Band.hi, some .reg, some .lo].flatMap fun seq =>
  [(Kind.plain, Action.allow), (.plain, .block), (.security, .block)].flatMap fun (k, a) =>
  allApplyTo.flatMap fun at_ => allTargets.map fun t => ⟨seq, k, at_, t, a⟩

/-- The ways a rule can reach the flow's device; each rule of a pair reaches it its own way. -/
def ApplyTo.vias : ApplyTo → List Via
  | .tag _ => [.member, .network]
  | _ => [.member]

/-- Whether alarm matching should mute an alarm that allow `a` and block `b` both match: when the
walk lets the block decide. An intel alarm only when that block is in the HI band: the alarm leads
to a HI auto-block rule, which a block in a lower band can't stand in for. -/
def mutes (a b : Spec) (va vb : Via) (intel : Bool) : Bool :=
  decide ((b.enforced vb).rank < (a.enforced va).rank) && (!intel || decide (getSeq b.seq b.kind = .hi))

def bool (b : Bool) : String := if b then "true" else "false"

/-- Every allow rule against every block rule that match the same flow, with the rule the walk
lets decide it and whether that mutes an alarm. -/
def pairsJs : List String :=
  (specs.filter (·.action == .allow)).flatMap fun a =>
  (specs.filter (·.action == .block)).flatMap fun b =>
  a.applyTo.vias.flatMap fun va => b.applyTo.vias.map fun vb =>
    let first := if (a.enforced va).rank < (b.enforced vb).rank then "a" else "b"
    "{\"a\":" ++ a.js ++ ",\"b\":" ++ b.js ++ ",\"viaA\":" ++ q va.js ++ ",\"viaB\":" ++ q vb.js ++
      ",\"enforced\":" ++ q first ++ ",\"mutes\":" ++ bool (mutes a b va vb false) ++
      ",\"mutesIntel\":" ++ bool (mutes a b va vb true) ++ "}"

/-- The chain each rule lands in, for an explicit `seq` and either action. -/
def placementJs : List String :=
  allApplyTo.flatMap fun a => allTargets.flatMap fun t => a.vias.flatMap fun v =>
  [Band.hi, .reg, .lo].flatMap fun b => [Action.allow, .block].map fun act =>
    ("{\"applyTo\":" ++ q a.js ++ ",\"type\":" ++ q t.js ++ ",\"via\":" ++ q v.js ++
      ",\"seq\":" ++ q (Spec.js.Band.chainSuffix b) ++
      ",\"action\":" ++ q (match act with | .allow => "allow" | .block => "block") ++
      ",\"chain\":" ++ q (Slot.chain ⟨b, placement a t v, act⟩) ++ "}")

/-- The band of a rule for every `seq` and kind. -/
def bandsJs : List String :=
  [none, some Band.hi, some .reg, some .lo].flatMap fun seq => [Kind.plain, .security].map fun k =>
    "{\"seq\":" ++ (match seq with | none => "null" | some b => q (Spec.js.Band.chainSuffix b)) ++
    ",\"kind\":" ++ q (match k with | .plain => "plain" | .security => "security") ++
    ",\"band\":" ++ q (Spec.js.Band.chainSuffix (getSeq seq k)) ++ "}"

def vectorsJs : String :=
  "{\"chains\":[" ++ ",".intercalate (walkOrder.map fun s => q s.chain) ++ "],\n" ++
  "\"bands\":[\n" ++ ",\n".intercalate bandsJs ++ "],\n" ++
  "\"placement\":[\n" ++ ",\n".intercalate placementJs ++ "],\n" ++
  "\"pairs\":[\n" ++ ",\n".intercalate pairsJs ++ "]}"

end RulePriority

def main : IO Unit := IO.println RulePriority.vectorsJs
