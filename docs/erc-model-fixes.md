# ERC template fixes (2026-11-30)

The pflow-rs contract backends found faults in the `erc/` templates. Matt
decided (2026-11-30) to fix them in pflow-rs's canonical list
(`pflow_tokenmodel::standards`) and upstream here and in go-pflow's
`examples/erc`. `erc/erc_models_test.go` runs each template with contract
semantics and fails on every fault below in the pre-fix templates.

## ERC-20 (`erc/erc020.go`)

- `transfer` and `burn` require `from == caller`. EIP-20 `transfer`
  "Transfers `_value` amount of tokens to address `_to`" from the caller; only
  `transferFrom` moves another account's tokens. OpenZeppelin
  `ERC20.transfer` and `ERC20Burnable.burn` act on `_msgSender()`.
- `approve` sets the allowance instead of adding to it, and only the owner
  sets it. EIP-20 `approve`: "If this function is called again it overwrites
  the current allowance with `_value`". In the model: the guard pins a
  binding, `owner == caller && current == allowances[owner][spender]`; an
  input arc takes `current` out of `allowances[owner][spender]` and the output
  arc puts `amount` in. The generated `approve` takes `current` as a
  compare-and-set argument (0 for a first approval).
- `mint` and `burn` move `totalSupply` by `amount`. The scalar arcs had no
  value, which the generator reads as 1: `totalSupply` moved by 1 while
  balances moved by `amount`.

## ERC-721 (`erc/erc0721.go`)

- `burn` requires `owners[tokenId] == from`: `from` was free, so a burn could
  charge the balance of an address that does not own the token.
- `setApprovalForAll` is keyed by the caller (`owner := caller`), never an
  owner parameter, and refuses `operator == address(0)`. EIP-721 manages "all
  of `msg.sender`'s assets"; OpenZeppelin `ERC721InvalidOperator`.
- `approve` refuses the current owner (OpenZeppelin 4.x `ERC721.approve`,
  "approval to current owner"); `transferFrom` and `mint` refuse
  `to == address(0)` (EIP-721 `transferFrom`: "Throws if `_to` is the zero
  address"; OpenZeppelin `ERC721InvalidReceiver`); `burn` clears the token's
  approval (OpenZeppelin `ERC721._update`).

## ERC-1155 (`erc/erc01155.go`)

- `mint` and `mintBatch` are privileged in the style ERC-20's `mint` already
  uses: `Roles: [minter]` in the model, `onlyOwner` in the generated contract
  (`mintBatch` was missing from the generator's privileged list, so anyone
  could call it). EIP-1155 leaves minting to the implementation; OpenZeppelin's
  presets gate it with `MINTER_ROLE`.
- `setApprovalForAll` is keyed by the caller. EIP-1155: approval "to manage
  all of the caller's tokens".

## ZKPoll (`erc/vote.go`)

- `castVote` wrote the uint `weight` into the bool `nullifiers` map. The
  nullifier arc now writes `true`; `tallies` still gets `weight`. The
  generated `castVote` is written by hand and was already right, so the
  contract does not change.

## Generator and runtime

- `solidity`: an input arc on an address or bool map emits `delete` (ERC-721
  and ERC-5725 `burn` left the owner set; transfer and burn now clear the
  approval). An input arc that names its own value on a numeric slot is no
  longer skipped as a read when an output writes the same slot (ERC-20
  `approve`); value-less read idioms (ERC-5725 `claim`) are unchanged.
  `internal/metamodel` and `public/state.js` apply the same read rule.
- `solidity/testgen`: `current` defaults to 0; the approve setup before
  `transferFrom` runs only for an allowance (`spender`) approve.
- `prover/erc020_gen.go` is regenerated: only the guard text in two comments
  changes. The circuits' constraints, and so their keys, are unchanged.
