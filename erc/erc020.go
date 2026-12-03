package erc

import (
	"github.com/stackdump/bitwrap-io/arc"
	"github.com/stackdump/bitwrap-io/internal/metamodel"
)

// ERC020 represents a fungible token template (ERC-20).
type ERC020 struct {
	BaseTemplate
}

// NewERC020 creates a new fungible token template.
func NewERC020(name, symbol string, decimals uint8) *ERC020 {
	schema := metamodel.NewSchema(name)
	schema.Version = "ERC-020:1.0.0"

	schema.AddState(metamodel.State{ID: "totalSupply", Type: "uint256"})
	schema.AddState(metamodel.State{ID: "balances", Type: "map[address]uint256", Exported: true, MerkleDepth: 20})
	schema.AddState(metamodel.State{ID: "allowances", Type: "map[address]map[address]uint256", Exported: true, MerkleDepth: 10})

	// transfer and burn move the caller's own tokens (EIP-20 transfer;
	// OpenZeppelin ERC20Burnable.burn): only transferFrom moves someone
	// else's, spending their allowance.
	schema.AddAction(metamodel.Action{ID: "transfer", Guard: "from == caller && balances[from] >= amount && to != address(0)", EventID: "Transfer"})
	// approve SETS the caller's allowance (EIP-20: "If this function is called
	// again it overwrites the current allowance with _value"). current is
	// pinned to the stored allowance by the guard; the input arc takes it out
	// and the output arc puts amount in, so the slot ends at exactly amount.
	schema.AddAction(metamodel.Action{ID: "approve", Guard: "owner == caller && current == allowances[owner][spender]", EventID: "Approve", Roles: []string{"owner"}})
	schema.AddAction(metamodel.Action{ID: "transferFrom", Guard: "balances[from] >= amount && allowances[from][caller] >= amount"})
	schema.AddAction(metamodel.Action{ID: "mint", Guard: "to != address(0)", EventID: "Mint", Roles: []string{"minter"}})
	// Range check derived from Guard "balances[from] >= amount" by the synthesizer.
	schema.AddAction(metamodel.Action{ID: "burn", Guard: "from == caller && balances[from] >= amount", EventID: "Burn"})

	schema.AddArc(metamodel.Arc{Source: "balances", Target: "transfer", Keys: []string{"from"}})
	schema.AddArc(metamodel.Arc{Source: "transfer", Target: "balances", Keys: []string{"to"}})
	schema.AddArc(metamodel.Arc{Source: "allowances", Target: "approve", Keys: []string{"owner", "spender"}, Value: "current"})
	schema.AddArc(metamodel.Arc{Source: "approve", Target: "allowances", Keys: []string{"owner", "spender"}, Value: "amount"})
	schema.AddArc(metamodel.Arc{Source: "balances", Target: "transferFrom", Keys: []string{"from"}})
	schema.AddArc(metamodel.Arc{Source: "allowances", Target: "transferFrom", Keys: []string{"from", "caller"}})
	schema.AddArc(metamodel.Arc{Source: "transferFrom", Target: "balances", Keys: []string{"to"}})
	schema.AddArc(metamodel.Arc{Source: "mint", Target: "balances", Keys: []string{"to"}})
	// totalSupply moves by amount, as balances do (a scalar arc with no value
	// would move 1 in the generated contract, breaking sum(balances) == totalSupply).
	schema.AddArc(metamodel.Arc{Source: "mint", Target: "totalSupply", Value: "amount"})
	schema.AddArc(metamodel.Arc{Source: "balances", Target: "burn", Keys: []string{"from"}})
	schema.AddArc(metamodel.Arc{Source: "totalSupply", Target: "burn", Value: "amount"})

	schema.AddEvent(metamodel.Event{ID: "Transfer", Signature: "Transfer(uint256,uint256,address,address,uint256)", Topic: "0x2241a25efee990cbf41182c5b8b2a9e8ff1fcf955ae348d3978a44e371396c36", Parameters: []metamodel.EventParameter{{Name: "epoch", Type: "uint256"}, {Name: "seq", Type: "uint256"}, {Name: "from", Type: "address", Indexed: true}, {Name: "to", Type: "address", Indexed: true}, {Name: "amount", Type: "uint256"}}})
	schema.AddEvent(metamodel.Event{ID: "Mint", Signature: "Mint(uint256,uint256,address,uint256)", Topic: "0xd9ebada3362b7013882590dab065144bb426bd677acedeff7bfe565c01d104f8", Parameters: []metamodel.EventParameter{{Name: "epoch", Type: "uint256"}, {Name: "seq", Type: "uint256"}, {Name: "to", Type: "address", Indexed: true}, {Name: "amount", Type: "uint256"}}})
	schema.AddEvent(metamodel.Event{ID: "Burn", Signature: "Burn(uint256,uint256,address,uint256)", Topic: "0xf425743f03337ed26b75c5a7d67af831219519d5494ba86024fd56f8270a197f", Parameters: []metamodel.EventParameter{{Name: "epoch", Type: "uint256"}, {Name: "seq", Type: "uint256"}, {Name: "from", Type: "address", Indexed: true}, {Name: "amount", Type: "uint256"}}})
	schema.AddEvent(metamodel.Event{ID: "Approve", Signature: "Approve(uint256,uint256,address,address,uint256)", Topic: "0x8564182643cdabb02bdf8c75c713ba3ebc123121157e7998f0681b5d20de89aa", Parameters: []metamodel.EventParameter{{Name: "epoch", Type: "uint256"}, {Name: "seq", Type: "uint256"}, {Name: "owner", Type: "address", Indexed: true}, {Name: "spender", Type: "address"}, {Name: "amount", Type: "uint256"}}})

	model := arc.FromSchema(schema)
	return &ERC020{BaseTemplate: BaseTemplate{schema: schema, model: model, metadata: TokenMetadata{Name: name, Symbol: symbol, Decimals: decimals, Standard: StandardERC020}, standard: StandardERC020}}
}
