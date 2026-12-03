package erc

import (
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stackdump/bitwrap-io/internal/metamodel"
	"github.com/stackdump/bitwrap-io/internal/metamodel/guard"
)

// These tests run the ERC templates the way a contract backend does (the
// generated Solidity, and pflow-rs's contract backends): a false guard
// reverts; an action's Roles require the caller to hold the role (the owner
// role is the action's own owner binding, any other role the genesis
// administrator); an arc on a numeric slot subtracts (input) or adds (output)
// its value and a slot that would go below zero reverts; an arc on an address
// or bool slot clears it (input) or assigns its value (output), except that an
// input whose state and keys an output arc also writes is a read, unless it
// names its own value on a numeric slot (ERC-20 approve: both apply); inputs
// apply before outputs, each in arc order. A
// value is a binding, a literal (1, true), or the default binding amount.
//
// Storage is dense over a small universe, so every guard read finds its
// type's zero rather than a missing key.

const zeroAddr = "0x0000000000000000000000000000000000000000"

var (
	alice = addr(0xa1) // the genesis administrator (contract owner, minter)
	bob   = addr(0xb0)
	carol = addr(0xc0)
	dave  = addr(0xd0)
	addrs = []string{zeroAddr, alice, bob, carol, dave}
	ids   = []string{"1", "2", "3"}
)

func addr(n int) string { return fmt.Sprintf("0x%040x", n) }

type machine struct {
	s     *metamodel.Schema
	state map[string]any
}

func newMachine(t *testing.T, s *metamodel.Schema) *machine {
	t.Helper()
	m := &machine{s: s, state: map[string]any{}}
	for _, st := range s.States {
		if st.IsToken() {
			m.state[st.ID] = int64(0)
			continue
		}
		m.state[st.ID] = zeroOf(t, st.Type)
	}
	return m
}

func zeroOf(t *testing.T, typ string) any {
	t.Helper()
	if strings.HasPrefix(typ, "map[") {
		end := strings.Index(typ, "]")
		key, elem := typ[4:end], typ[end+1:]
		keys := addrs
		if key != "address" {
			keys = ids
		}
		m := make(map[string]any, len(keys))
		for _, k := range keys {
			m[k] = zeroOf(t, elem)
		}
		return m
	}
	switch typ {
	case "uint256", "":
		return int64(0)
	case "address":
		return zeroAddr
	case "bool":
		return false
	}
	t.Fatalf("no zero for type %q", typ)
	return nil
}

func leafType(typ string) string {
	for strings.HasPrefix(typ, "map[") {
		typ = typ[strings.Index(typ, "]")+1:]
	}
	if typ == "" {
		return "uint256"
	}
	return typ
}

func deepCopy(v any) any {
	if m, ok := v.(map[string]any); ok {
		c := make(map[string]any, len(m))
		for k, x := range m {
			c[k] = deepCopy(x)
		}
		return c
	}
	return v
}

func (m *machine) fire(t *testing.T, action string, b map[string]any) bool {
	t.Helper()
	a := m.s.ActionByID(action)
	if a == nil {
		t.Fatalf("no action %q", action)
	}
	for _, role := range a.Roles {
		holder := alice
		if role == "owner" {
			holder, _ = b["owner"].(string)
		}
		if b["caller"] != holder {
			return false
		}
	}
	if a.Guard != "" {
		env := make(map[string]any, len(m.state)+len(b))
		for k, v := range m.state {
			env[k] = v
		}
		for k, v := range b {
			env[k] = v
		}
		ok, err := guard.Evaluate(a.Guard, env, nil)
		if err != nil {
			t.Fatalf("%s guard %q: %v", action, a.Guard, err)
		}
		if !ok {
			return false
		}
	}

	writes := map[string]bool{}
	for _, arc := range m.s.OutputArcs(action) {
		writes[arc.Target+"|"+strings.Join(arc.Keys, ",")] = true
	}
	next := deepCopy(m.state).(map[string]any)
	for _, arc := range m.s.InputArcs(action) {
		st := m.s.StateByID(arc.Source)
		if !st.IsToken() && writes[arc.Source+"|"+strings.Join(arc.Keys, ",")] && !(leafType(st.Type) == "uint256" && arc.Value != "") {
			continue // a read: the output arc writes the slot
		}
		if !applyArc(t, next, st, arc, b, false) {
			return false
		}
	}
	for _, arc := range m.s.OutputArcs(action) {
		if !applyArc(t, next, m.s.StateByID(arc.Target), arc, b, true) {
			return false
		}
	}
	m.state = next
	return true
}

func applyArc(t *testing.T, storage map[string]any, st *metamodel.State, arc metamodel.Arc, b map[string]any, output bool) bool {
	t.Helper()
	if st.IsToken() {
		cur := storage[st.ID].(int64)
		if output {
			storage[st.ID] = cur + 1
		} else if cur < 1 {
			return false
		} else {
			storage[st.ID] = cur - 1
		}
		return true
	}
	parent, key := storage, st.ID
	for i, k := range arc.Keys {
		kv, ok := b[k]
		if !ok {
			t.Fatalf("arc %s->%s: key %q unbound", arc.Source, arc.Target, k)
		}
		if i == 0 {
			parent = storage[st.ID].(map[string]any)
		} else {
			parent = parent[key].(map[string]any)
		}
		key = fmt.Sprint(kv)
		if _, ok := parent[key]; !ok {
			t.Fatalf("arc %s->%s: key %q=%v outside the universe", arc.Source, arc.Target, k, kv)
		}
	}
	vname := arc.Value
	if vname == "" {
		vname = "amount"
	}
	switch leaf := leafType(st.Type); leaf {
	case "uint256":
		n, err := strconv.ParseInt(vname, 10, 64)
		if err != nil {
			v, ok := b[vname].(int64)
			if !ok {
				t.Fatalf("arc %s->%s writes %s=%v (%T) into a uint256 slot of %s", arc.Source, arc.Target, vname, b[vname], b[vname], st.ID)
			}
			n = v
		}
		cur := parent[key].(int64)
		if output {
			parent[key] = cur + n
		} else if cur < n {
			return false
		} else {
			parent[key] = cur - n
		}
	default:
		if !output {
			parent[key] = zeroOf(t, leaf)
			return true
		}
		var v any
		switch vname {
		case "true":
			v = true
		case "false":
			v = false
		default:
			var ok bool
			if v, ok = b[vname]; !ok {
				t.Fatalf("arc %s->%s: value %q unbound", arc.Source, arc.Target, vname)
			}
		}
		if _, isStr := v.(string); leaf == "address" && !isStr {
			t.Fatalf("arc %s->%s writes %s=%v (%T) into an address slot of %s", arc.Source, arc.Target, vname, v, v, st.ID)
		}
		if _, isBool := v.(bool); leaf == "bool" && !isBool {
			t.Fatalf("arc %s->%s writes %s=%v (%T) into a bool slot of %s", arc.Source, arc.Target, vname, v, v, st.ID)
		}
		parent[key] = v
	}
	return true
}

func (m *machine) uintMap(id string) map[string]any { return m.state[id].(map[string]any) }

// invariants are the laws each template must keep. The bitwrap templates
// declare no constraints, so the test states them: ERC-20 conservation and
// non-negativity, ERC-721 exact ownership accounting, ERC-1155 non-negativity.
func (m *machine) invariants() error {
	if bal, ok := m.state["balances"].(map[string]any); ok {
		var walk func(v any) error
		walk = func(v any) error {
			if mm, ok := v.(map[string]any); ok {
				for _, x := range mm {
					if err := walk(x); err != nil {
						return err
					}
				}
				return nil
			}
			if v.(int64) < 0 {
				return fmt.Errorf("negative balance %d", v)
			}
			return nil
		}
		if err := walk(bal); err != nil {
			return err
		}
	}
	if total, ok := m.state["totalSupply"].(int64); ok {
		var sum int64
		for _, v := range m.uintMap("balances") {
			sum += v.(int64)
		}
		if sum != total {
			return fmt.Errorf("sum(balances) = %d, totalSupply = %d", sum, total)
		}
	}
	if owners, ok := m.state["owners"].(map[string]any); ok {
		count := map[string]int64{}
		for _, o := range owners {
			if o != zeroAddr {
				count[o.(string)]++
			}
		}
		for a, v := range m.uintMap("balances") {
			if a != zeroAddr && v.(int64) != count[a] {
				return fmt.Errorf("balances[%s] = %d, owns %d", a, v, count[a])
			}
		}
	}
	return nil
}

func bindingNames(t *testing.T, s *metamodel.Schema, action string) []string {
	t.Helper()
	names := map[string]bool{"caller": true}
	if g := s.ActionByID(action).Guard; g != "" {
		c, err := guard.Compile(g)
		if err != nil {
			t.Fatal(err)
		}
		var walk func(n guard.Node)
		walk = func(n guard.Node) {
			switch x := n.(type) {
			case *guard.Identifier:
				names[x.Name] = true
			case *guard.BinaryOp:
				walk(x.Left)
				walk(x.Right)
			case *guard.UnaryOp:
				walk(x.Operand)
			case *guard.IndexExpr:
				walk(x.Object)
				walk(x.Index)
			case *guard.FieldExpr:
				walk(x.Object)
			case *guard.CallExpr:
				for _, a := range x.Args {
					walk(a)
				}
			}
		}
		walk(c.AST())
	}
	for _, arc := range append(s.InputArcs(action), s.OutputArcs(action)...) {
		st := s.StateByID(arc.Source)
		if st == nil || st.ID == "" || arc.Source == action {
			st = s.StateByID(arc.Target)
		}
		if st.IsToken() {
			continue
		}
		for _, k := range arc.Keys {
			names[k] = true
		}
		v := arc.Value
		if v == "" {
			v = "amount"
		}
		if _, err := strconv.ParseInt(v, 10, 64); err != nil && v != "true" && v != "false" {
			names[v] = true
		}
	}
	var out []string
	for n := range names {
		if s.StateByID(n) == nil {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (m *machine) randomBindings(t *testing.T, r *rand.Rand, action string) map[string]any {
	b := map[string]any{}
	pick := func(xs []string) string { return xs[r.Intn(len(xs))] }
	for _, n := range bindingNames(t, m.s, action) {
		switch n {
		case "amount", "current", "weight":
			b[n] = int64(r.Intn(5))
		case "tokenId", "id", "nullifier", "choice":
			b[n] = pick(ids)
		case "isApproved":
			b[n] = r.Intn(2) == 0
		default:
			b[n] = pick(addrs)
		}
	}
	b["caller"] = pick(addrs[1:])
	if r.Intn(2) == 0 {
		if _, ok := b["from"]; ok {
			b["from"] = b["caller"]
		}
		if _, ok := b["owner"]; ok {
			b["owner"] = b["caller"]
		}
	}
	if tok, ok := b["tokenId"].(string); ok && r.Intn(2) == 0 {
		if owners, ok := m.state["owners"].(map[string]any); ok {
			b["from"] = owners[tok]
			if r.Intn(2) == 0 {
				b["caller"] = owners[tok]
			}
		}
	}
	if _, ok := b["current"]; ok && r.Intn(4) != 0 {
		b["current"] = m.uintMap("allowances")[b["owner"].(string)].(map[string]any)[b["spender"].(string)]
	}
	return b
}

// TestTemplatesKeepInvariantsOnRandomWalk fires random actions with random
// bindings and checks the template's invariants after every firing that does
// not revert, and that every action fires at least once.
func TestTemplatesKeepInvariantsOnRandomWalk(t *testing.T) {
	const steps = 4000
	for _, tc := range []struct {
		name string
		tmpl Template
	}{
		{"ERC20", NewERC020("T", "T", 18)},
		{"ERC721", NewERC0721("N", "N")},
		{"ERC1155", NewERC01155("M")},
	} {
		for seed := int64(1); seed <= 5; seed++ {
			t.Run(fmt.Sprintf("%s/seed%d", tc.name, seed), func(t *testing.T) {
				s := tc.tmpl.Schema()
				m := newMachine(t, s)
				r := rand.New(rand.NewSource(seed))
				fired := map[string]int{}
				for i := 0; i < steps; i++ {
					a := s.Actions[r.Intn(len(s.Actions))].ID
					b := m.randomBindings(t, r, a)
					if !m.fire(t, a, b) {
						continue
					}
					fired[a]++
					if err := m.invariants(); err != nil {
						t.Fatalf("step %d: %s %v: %v", i, a, b, err)
					}
				}
				for _, a := range s.Actions {
					if fired[a.ID] == 0 {
						t.Errorf("action %s never fired in %d steps", a.ID, steps)
					}
				}
			})
		}
	}
}

func TestERC20StrangerCannotMoveTokens(t *testing.T) {
	m := newMachine(t, NewERC020("T", "T", 18).Schema())
	if !m.fire(t, "mint", map[string]any{"caller": alice, "to": alice, "amount": int64(10)}) {
		t.Fatal("minter could not mint")
	}
	if m.fire(t, "mint", map[string]any{"caller": bob, "to": bob, "amount": int64(10)}) {
		t.Fatal("a stranger minted")
	}
	if m.fire(t, "transfer", map[string]any{"caller": bob, "from": alice, "to": bob, "amount": int64(3)}) {
		t.Fatal("a stranger moved alice's tokens with transfer")
	}
	if m.fire(t, "burn", map[string]any{"caller": bob, "from": alice, "amount": int64(3)}) {
		t.Fatal("a stranger burned alice's tokens")
	}
	if !m.fire(t, "transfer", map[string]any{"caller": alice, "from": alice, "to": bob, "amount": int64(3)}) {
		t.Fatal("alice could not transfer her own tokens")
	}
	if !m.fire(t, "burn", map[string]any{"caller": alice, "from": alice, "amount": int64(2)}) {
		t.Fatal("alice could not burn her own tokens")
	}
	if m.state["totalSupply"] != int64(8) {
		t.Fatalf("totalSupply %v, want 8 (mint and burn move amount)", m.state["totalSupply"])
	}
}

func TestERC20ApproveSetsNotAdds(t *testing.T) {
	m := newMachine(t, NewERC020("T", "T", 18).Schema())
	allowance := func() any { return m.uintMap("allowances")[alice].(map[string]any)[bob] }
	approve := func(caller string, amount, current int64) bool {
		return m.fire(t, "approve", map[string]any{"caller": caller, "owner": alice, "spender": bob, "amount": amount, "current": current})
	}
	if !approve(alice, 5, 0) || allowance() != int64(5) {
		t.Fatalf("first approve: allowance %v", allowance())
	}
	if !approve(alice, 3, 5) || allowance() != int64(3) {
		t.Fatalf("second approve must set 3, not add to 8: allowance %v", allowance())
	}
	if approve(alice, 7, 0) {
		t.Fatal("approve with a stale current must revert")
	}
	if approve(carol, 9, 3) {
		t.Fatal("a stranger set alice's allowance")
	}
}

func TestERC721BurnTiesFromToOwner(t *testing.T) {
	m := newMachine(t, NewERC0721("N", "N").Schema())
	if !m.fire(t, "mint", map[string]any{"caller": alice, "to": alice, "tokenId": "1"}) {
		t.Fatal("mint refused")
	}
	if !m.fire(t, "mint", map[string]any{"caller": alice, "to": bob, "tokenId": "2"}) {
		t.Fatal("mint refused")
	}
	if m.fire(t, "burn", map[string]any{"caller": alice, "from": bob, "tokenId": "1"}) {
		t.Fatal("burn charged bob's balance for alice's token")
	}
	if m.fire(t, "burn", map[string]any{"caller": bob, "from": alice, "tokenId": "1"}) {
		t.Fatal("a stranger burned alice's token")
	}
	if m.fire(t, "setApprovalForAll", map[string]any{"caller": alice, "operator": zeroAddr, "isApproved": true}) {
		t.Fatal("approving address(0) as operator must revert")
	}
	if !m.fire(t, "setApprovalForAll", map[string]any{"caller": alice, "operator": carol, "isApproved": true}) {
		t.Fatal("setApprovalForAll refused")
	}
	if m.uintMap("operators")[alice].(map[string]any)[carol] != true {
		t.Fatal("operator must be recorded under the caller")
	}
	if !m.fire(t, "burn", map[string]any{"caller": carol, "from": alice, "tokenId": "1"}) {
		t.Fatal("an operator could not burn")
	}
	if m.uintMap("owners")["1"] != zeroAddr {
		t.Fatal("burn must clear the owner")
	}
	if err := m.invariants(); err != nil {
		t.Fatal(err)
	}
}

func TestERC1155MintIsPrivileged(t *testing.T) {
	m := newMachine(t, NewERC01155("M").Schema())
	for _, a := range []string{"mint", "mintBatch"} {
		if m.fire(t, a, map[string]any{"caller": bob, "to": bob, "id": "1", "amount": int64(5)}) {
			t.Fatalf("a stranger called %s", a)
		}
		if !m.fire(t, a, map[string]any{"caller": alice, "to": bob, "id": "1", "amount": int64(5)}) {
			t.Fatalf("the minter could not call %s", a)
		}
	}
	if !m.fire(t, "setApprovalForAll", map[string]any{"caller": bob, "operator": carol, "isApproved": true}) {
		t.Fatal("setApprovalForAll refused")
	}
	if m.uintMap("operators")[bob].(map[string]any)[carol] != true {
		t.Fatal("operator must be recorded under the caller")
	}
}

func TestZKPollNullifierIsBool(t *testing.T) {
	m := newMachine(t, NewVote("P").Schema())
	m.state["pollConfig"] = int64(1)
	m.state["registrySlots"] = int64(2)
	vote := map[string]any{"caller": bob, "nullifier": "1", "choice": "2", "weight": int64(3)}
	if !m.fire(t, "castVote", vote) {
		t.Fatal("castVote refused")
	}
	if got := m.uintMap("nullifiers")["1"]; got != true {
		t.Fatalf("nullifiers[1] = %v (%T), want true", got, got)
	}
	if got := m.uintMap("tallies")["2"]; got != int64(3) {
		t.Fatalf("tallies[2] = %v, want the weight 3", got)
	}
	if m.fire(t, "castVote", vote) {
		t.Fatal("a nullifier voted twice")
	}
}
