package ledgerservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// assertNoError fails the test immediately when err is non-nil.
func assertNoError(t *testing.T, err error, ctx string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: unexpected error: %v", ctx, err)
	}
}

// assertErrorIs fails the test when err does not wrap want.
func assertErrorIs(t *testing.T, err error, want error, ctx string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected error %v, got nil", ctx, want)
	}
	if !errors.Is(err, want) {
		t.Errorf("%s: error = %v, want %v", ctx, err, want)
	}
}

// assertBalance checks a single account balance inside a snapshot.
func assertBalance(t *testing.T, snap LedgerSnapshot, accountID string, want int64) {
	t.Helper()
	acct, ok := snap.Accounts[accountID]
	if !ok {
		t.Fatalf("account %q is missing from the snapshot", accountID)
	}
	if acct.Balance != want {
		t.Errorf("account %q balance = %d, want %d", accountID, acct.Balance, want)
	}
}

// findTransaction returns the transaction with the given ID or fails the test.
func findTransaction(t *testing.T, snap LedgerSnapshot, id string) Transaction {
	t.Helper()
	for _, tx := range snap.Transactions {
		if tx.ID == id {
			return tx
		}
	}
	t.Fatalf("transaction %q is missing from the snapshot", id)
	return Transaction{}
}

// assertBalanced verifies that the entries of a transaction sum to zero and
// that no leg carries a zero delta or a blank account id.
func assertBalanced(t *testing.T, tx *Transaction) {
	t.Helper()
	if tx == nil {
		t.Fatal("assertBalanced called with a nil transaction")
	}
	var sum int64
	for _, e := range tx.Entries {
		if e.AccountID == "" {
			t.Errorf("transaction %q has an entry without an account id", tx.ID)
		}
		if e.Delta == 0 {
			t.Errorf("transaction %q has a zero delta on account %q", tx.ID, e.AccountID)
		}
		sum += e.Delta
	}
	if sum != 0 {
		t.Errorf("transaction %q is unbalanced: deltas sum to %d", tx.ID, sum)
	}
}

// assertGlobalInvariants verifies the rules that must hold for every snapshot
// the ledger ever produces: the books balance, user accounts never go
// negative, and every recorded transaction is internally balanced.
func assertGlobalInvariants(t *testing.T, snap LedgerSnapshot) {
	t.Helper()
	var total int64
	for id, acct := range snap.Accounts {
		total += acct.Balance
		if acct.ID != id {
			t.Errorf("account map key %q does not match account id %q", id, acct.ID)
		}
		if !acct.SystemAccount && acct.Balance < 0 {
			t.Errorf("user account %q has a negative balance of %d", id, acct.Balance)
		}
	}
	if total != 0 {
		t.Errorf("ledger is not balanced: balances sum to %d", total)
	}
	for i := range snap.Transactions {
		assertBalanced(t, &snap.Transactions[i])
	}
}

func TestDoubleEntryAndNonNegativeBalances(t *testing.T) {
	l := NewLedger()
	if l == nil {
		t.Fatal("NewLedger returned nil")
	}

	const (
		actor = "tester"
		alice = "acct-alice"
		bob   = "acct-bob"
	)

	for _, id := range []string{alice, bob} {
		if err := l.CreateAccount(id); err != nil {
			t.Fatalf("open account %q: %v", id, err)
		}
	}

	// --- deposit ----------------------------------------------------------
	const depositKey = "idem-dep-001"
	dep, err := l.Deposit(depositKey, actor, alice, 1000)
	assertNoError(t, err, "deposit 1000 into alice")
	if dep == nil {
		t.Fatal("deposit returned a nil transaction")
	}
	if dep.Kind != TransactionKindDeposit {
		t.Errorf("deposit kind = %q, want %q", dep.Kind, TransactionKindDeposit)
	}
	if dep.IdempotencyKey != depositKey {
		t.Errorf("deposit idempotency key = %q, want %q", dep.IdempotencyKey, depositKey)
	}
	if dep.Actor != actor {
		t.Errorf("deposit actor = %q, want %q", dep.Actor, actor)
	}
	if len(dep.Entries) != 2 {
		t.Fatalf("deposit has %d entries, want 2", len(dep.Entries))
	}
	assertBalanced(t, dep)

	snap := l.Snapshot()
	assertBalance(t, snap, alice, 1000)
	assertBalance(t, snap, bob, 0)
	// A system account is allowed to go negative: it is the mint.
	assertBalance(t, snap, TreasuryAccountID, -1000)
	if n := countKind(snap, TransactionKindDeposit); n != 1 {
		t.Errorf("deposit transactions = %d, want 1", n)
	}
	assertGlobalInvariants(t, snap)

	// --- deposit validation -------------------------------------------------
	_, err = l.Deposit("", actor, alice, 10)
	assertErrorIs(t, err, ErrMissingIdempotencyKey, "deposit without idempotency key")
	_, err = l.Deposit("   ", actor, alice, 10)
	assertErrorIs(t, err, ErrMissingIdempotencyKey, "deposit with blank idempotency key")
	_, err = l.Deposit(depositKey, "  ", alice, 10)
	assertErrorIs(t, err, ErrMissingActor, "deposit without actor")
	_, err = l.Deposit(depositKey, actor, "", 10)
	assertErrorIs(t, err, ErrAccountIDRequired, "deposit into blank account")
	_, err = l.Deposit(depositKey, actor, alice, 0)
	assertErrorIs(t, err, ErrInvalidAmount, "deposit of zero")
	_, err = l.Deposit(depositKey, actor, alice, -5)
	assertErrorIs(t, err, ErrInvalidAmount, "deposit of negative amount")
	_, err = l.Deposit("idem-dep-404", actor, "ghost", 10)
	assertErrorIs(t, err, ErrAccountNotFound, "deposit into unknown account")

	// A rejected deposit must not have touched the books.
	assertBalance(t, l.Snapshot(), alice, 1000)
	assertBalance(t, l.Snapshot(), TreasuryAccountID, -1000)

	// --- deposit idempotency replay ----------------------------------------
	replayDep, err := l.Deposit(depositKey, actor, alice, 1000)
	assertNoError(t, err, "replayed deposit")
	if replayDep == nil || replayDep.ID != dep.ID {
		t.Fatalf("replayed deposit = %+v, want the original transaction %q", replayDep, dep.ID)
	}
	snap = l.Snapshot()
	assertBalance(t, snap, alice, 1000)
	assertBalance(t, snap, TreasuryAccountID, -1000)
	if n := countKind(snap, TransactionKindDeposit); n != 1 {
		t.Errorf("after replay deposit transactions = %d, want 1", n)
	}

	// --- deposit idempotency conflict --------------------------------------
	_, err = l.Deposit(depositKey, actor, alice, 1001)
	assertErrorIs(t, err, ErrIdempotencyConflict, "deposit replay with a different amount")
	assertBalance(t, l.Snapshot(), alice, 1000)

	// --- transfer -----------------------------------------------------------
	const transferKey = "idem-xfer-001"
	tx, replayed, err := l.Transfer(transferKey, actor, alice, bob, 350)
	assertNoError(t, err, "transfer 350 from alice to bob")
	if replayed {
		t.Error("first transfer was reported as a replay")
	}
	if tx == nil {
		t.Fatal("transfer returned a nil transaction")
	}
	if tx.Kind != TransactionKindTransfer {
		t.Errorf("transfer kind = %q, want %q", tx.Kind, TransactionKindTransfer)
	}
	if len(tx.Entries) != 2 {
		t.Fatalf("transfer has %d entries, want 2", len(tx.Entries))
	}
	assertBalanced(t, tx)

	snap = l.Snapshot()
	assertBalance(t, snap, alice, 650)
	assertBalance(t, snap, bob, 350)
	assertBalance(t, snap, TreasuryAccountID, -1000)
	if n := countKind(snap, TransactionKindTransfer); n != 1 {
		t.Errorf("transfer transactions = %d, want 1", n)
	}
	assertGlobalInvariants(t, snap)

	// --- transfer validation ------------------------------------------------
	_, _, err = l.Transfer("", actor, alice, bob, 10)
	assertErrorIs(t, err, ErrMissingIdempotencyKey, "transfer without idempotency key")
	_, _, err = l.Transfer(transferKey, "", alice, bob, 10)
	assertErrorIs(t, err, ErrMissingActor, "transfer without actor")
	_, _, err = l.Transfer("idem-xfer-400", actor, "", bob, 10)
	assertErrorIs(t, err, ErrAccountIDRequired, "transfer from blank account")
	_, _, err = l.Transfer("idem-xfer-401", actor, alice, "  ", 10)
	assertErrorIs(t, err, ErrAccountIDRequired, "transfer to blank account")
	_, _, err = l.Transfer("idem-xfer-402", actor, alice, alice, 10)
	assertErrorIs(t, err, ErrSameAccount, "self transfer")
	_, _, err = l.Transfer("idem-xfer-403", actor, alice, bob, 0)
	assertErrorIs(t, err, ErrInvalidAmount, "zero transfer")
	_, _, err = l.Transfer("idem-xfer-404", actor, alice, bob, -1)
	assertErrorIs(t, err, ErrInvalidAmount, "negative transfer")
	_, _, err = l.Transfer("idem-xfer-405", actor, alice, "ghost", 10)
	assertErrorIs(t, err, ErrAccountNotFound, "transfer to unknown account")
	_, _, err = l.Transfer("idem-xfer-406", actor, "ghost", bob, 10)
	assertErrorIs(t, err, ErrAccountNotFound, "transfer from unknown account")

	// Overdraft must be rejected: bob only holds 350.
	_, _, err = l.Transfer("idem-xfer-407", actor, bob, alice, 5000)
	assertErrorIs(t, err, ErrInsufficientFunds, "overdraft transfer")
	// And so must a transfer that would drive a user account negative.
	_, _, err = l.Transfer("idem-xfer-408", actor, alice, bob, 100000)
	assertErrorIs(t, err, ErrInsufficientFunds, "overdraft transfer from alice")

	snap = l.Snapshot()
	assertBalance(t, snap, alice, 650)
	assertBalance(t, snap, bob, 350)
	if n := countKind(snap, TransactionKindTransfer); n != 1 {
		t.Errorf("after rejected transfers, transfer transactions = %d, want 1", n)
	}
	assertGlobalInvariants(t, snap)

	// --- transfer idempotency replay ----------------------------------------
	replayTx, replayed, err := l.Transfer(transferKey, actor, alice, bob, 350)
	assertNoError(t, err, "replayed transfer")
	if !replayed {
		t.Error("replayed transfer was not flagged as a replay")
	}
	if replayTx == nil || replayTx.ID != tx.ID {
		t.Fatalf("replayed transfer = %+v, want the original transaction %q", replayTx, tx.ID)
	}
	snap = l.Snapshot()
	assertBalance(t, snap, alice, 650)
	assertBalance(t, snap, bob, 350)
	if n := countKind(snap, TransactionKindTransfer); n != 1 {
		t.Errorf("after replay, transfer transactions = %d, want 1", n)
	}

	// --- transfer idempotency conflict --------------------------------------
	_, _, err = l.Transfer(transferKey, actor, alice, bob, 351)
	assertErrorIs(t, err, ErrIdempotencyConflict, "transfer replay with a different amount")
	assertBalance(t, l.Snapshot(), alice, 650)

	// --- refund -------------------------------------------------------------
	const refundKey = "idem-refund-001"
	refund, err := l.Refund(refundKey, actor, tx.ID)
	assertNoError(t, err, "refund transfer "+tx.ID)
	if refund == nil {
		t.Fatal("refund returned a nil transaction")
	}
	if refund.Kind != TransactionKindRefund {
		t.Errorf("refund kind = %q, want %q", refund.Kind, TransactionKindRefund)
	}
	if refund.ReversedTxID != tx.ID {
		t.Errorf("refund ReversedTxID = %q, want %q", refund.ReversedTxID, tx.ID)
	}
	if len(refund.Entries) != len(tx.Entries) {
		t.Errorf("refund has %d entries, want %d", len(refund.Entries), len(tx.Entries))
	}
	assertBalanced(t, refund)

	snap = l.Snapshot()
	assertBalance(t, snap, alice, 1000)
	assertBalance(t, snap, bob, 0)
	assertBalance(t, snap, TreasuryAccountID, -1000)
	if n := countKind(snap, TransactionKindRefund); n != 1 {
		t.Errorf("refund transactions = %d, want 1", n)
	}
	// The original transfer must now point back at the refund.
	if got := findTransaction(t, snap, tx.ID).ReversedTxID; got != refund.ID {
		t.Errorf("transfer %q ReversedTxID = %q, want %q", tx.ID, got, refund.ID)
	}
	assertGlobalInvariants(t, snap)

	// --- refund idempotency replay ------------------------------------------
	replayRefund, err := l.Refund(refundKey, actor, tx.ID)
	assertNoError(t, err, "replayed refund")
	if replayRefund == nil || replayRefund.ID != refund.ID {
		t.Fatalf("replayed refund = %+v, want the original refund %q", replayRefund, refund.ID)
	}
	snap = l.Snapshot()
	assertBalance(t, snap, alice, 1000)
	assertBalance(t, snap, bob, 0)
	if n := countKind(snap, TransactionKindRefund); n != 1 {
		t.Errorf("after replay, refund transactions = %d, want 1", n)
	}

	// --- refund idempotency conflict ----------------------------------------
	_, err = l.Refund(refundKey, actor, dep.ID)
	assertErrorIs(t, err, ErrIdempotencyConflict, "refund replay against a different transaction")

	// --- refund validation --------------------------------------------------
	_, err = l.Refund("", actor, tx.ID)
	assertErrorIs(t, err, ErrMissingIdempotencyKey, "refund without idempotency key")
	_, err = l.Refund(refundKey, "  ", tx.ID)
	assertErrorIs(t, err, ErrMissingActor, "refund without actor")
	_, err = l.Refund("idem-refund-400", actor, "  ")
	assertErrorIs(t, err, ErrTransactionNotFound, "refund with blank tx id")
	_, err = l.Refund("idem-refund-401", actor, "tx-999999")
	assertErrorIs(t, err, ErrTransactionNotFound, "refund of unknown transaction")

	// A rejected refund must not have moved any money.
	snap = l.Snapshot()
	assertBalance(t, snap, alice, 1000)
	assertBalance(t, snap, bob, 0)
	if n := countKind(snap, TransactionKindRefund); n != 1 {
		t.Errorf("after rejected refunds, refund transactions = %d, want 1", n)
	}
	assertGlobalInvariants(t, snap)

	// --- snapshot isolation -------------------------------------------------
	isolated := l.Snapshot()
	if len(isolated.Transactions) == 0 {
		t.Fatal("snapshot contains no transactions")
	}
	isolated.Accounts[alice] = Account{ID: alice, Balance: 424242}
	isolated.Transactions[0] = Transaction{ID: "tampered"}
	assertBalance(t, l.Snapshot(), alice, 1000)
	if got := findTransaction(t, l.Snapshot(), dep.ID); got.ID != dep.ID {
		t.Errorf("mutating a snapshot changed the ledger: got %q", got.ID)
	}

	assertGlobalInvariants(t, l.Snapshot())
}

func TestAtomicRollbackOnFailedRefund(t *testing.T) {
	const (
		alice = "acct-alice"
		bob   = "acct-bob"
		carol = "acct-carol"
	)

	l := NewLedger()
	if l == nil {
		t.Fatal("NewLedger returned nil")
	}

	for _, acct := range []string{alice, bob, carol} {
		if err := l.CreateAccount(acct); err != nil {
			t.Fatalf("create account %q: %v", acct, err)
		}
	}

	if _, err := l.Deposit("idem-deposit-alice", "tester", alice, 1000); err != nil {
		t.Fatalf("deposit into %q: %v", alice, err)
	}

	tx1, _, err := l.Transfer("idem-transfer-1", "tester", alice, bob, 350)
	if err != nil {
		t.Fatalf("transfer %q -> %q: %v", alice, bob, err)
	}

	// Drain bob so the reversal of tx1 (bob -350) would push him negative.
	if _, _, err := l.Transfer("idem-drain-bob", "tester", bob, carol, 350); err != nil {
		t.Fatalf("drain %q -> %q: %v", bob, carol, err)
	}

	assertBalance(t, l.Snapshot(), alice, 650)
	assertBalance(t, l.Snapshot(), bob, 0)
	assertBalance(t, l.Snapshot(), carol, 350)

	_, err = l.Refund("idem-refund-fail", "tester", tx1.ID)
	if err == nil {
		t.Fatal("expected refund of tx1 to fail, got nil error")
	}
	if !errors.Is(err, ErrNegativeUserBalance) {
		t.Fatalf("expected error wrapping ErrNegativeUserBalance, got %v", err)
	}

	// Nothing may have been committed: alice must not have been credited +350.
	assertBalance(t, l.Snapshot(), alice, 650)
	assertBalance(t, l.Snapshot(), bob, 0)
	assertBalance(t, l.Snapshot(), carol, 350)

	if got := findTransaction(t, l.Snapshot(), tx1.ID); got.ReversedTxID != "" {
		t.Errorf("tx1 should not be reversed after failed refund: got ReversedTxID %q", got.ReversedTxID)
	}

	assertGlobalInvariants(t, l.Snapshot())
}

func TestEmitDemoEvidence(t *testing.T) {
	l := NewLedger()
	if l == nil {
		t.Fatal("NewLedger returned nil")
	}

	trace, snap, err := l.RunPeerTransferJourney()
	assertNoError(t, err, "run peer transfer journey")

	if trace.JourneyID == "" {
		t.Error("journey trace has an empty journey id")
	}
	if len(trace.Steps) == 0 {
		t.Fatal("journey trace recorded no steps")
	}
	if len(trace.Transfers) == 0 {
		t.Fatal("journey trace recorded no transfers")
	}
	if !trace.Passed {
		var failures []string
		for _, s := range trace.Steps {
			if s.Error != "" {
				failures = append(failures, fmt.Sprintf("%s: %s", s.StepID, s.Error))
			}
		}
		t.Errorf("journey did not pass; failing steps: %s", strings.Join(failures, "; "))
	}

	for i, s := range trace.Steps {
		if s.StepID == "" {
			t.Errorf("step %d has an empty step id", i)
		}
		if s.Action == "" {
			t.Errorf("step %q has an empty action", s.StepID)
		}
		if s.Status == "" {
			t.Errorf("step %q has an empty status", s.StepID)
		}
	}

	retried := 0
	for _, ev := range trace.Transfers {
		if ev.TxID == "" {
			t.Error("transfer event with an empty tx id")
		}
		if ev.IdempotencyKey == "" {
			t.Errorf("transfer %q has an empty idempotency key", ev.TxID)
		}
		if ev.From == "" || ev.To == "" {
			t.Errorf("transfer %q is missing a counterparty", ev.TxID)
		}
		if ev.Amount <= 0 {
			t.Errorf("transfer %q has a non-positive amount %d", ev.TxID, ev.Amount)
		}
		if ev.Retried {
			retried++
			if ev.DuplicateOf == "" {
				t.Errorf("retried transfer %q does not point at its duplicate", ev.TxID)
			}
		} else if ev.DuplicateOf != "" {
			t.Errorf("transfer %q is not a retry but claims DuplicateOf %q", ev.TxID, ev.DuplicateOf)
		}
	}
	if retried == 0 {
		t.Error("journey did not exercise the idempotent retry path")
	}

	var total int64
	for id, bal := range trace.FinalBalances {
		total += bal
		if strings.HasPrefix(id, "system:") {
			continue
		}
		if bal < 0 {
			t.Errorf("final balance of user account %q is negative: %d", id, bal)
		}
	}
	if total != 0 {
		t.Errorf("final balances do not sum to zero: %d", total)
	}

	// The ledger itself must still satisfy its invariants.
	assertGlobalInvariants(t, snap)

	// --- evidence serialisation --------------------------------------------
	data, err := json.MarshalIndent(trace, "", "  ")
	assertNoError(t, err, "marshal journey trace")
	if !strings.Contains(string(data), "\"journey_id\"") {
		t.Error("marshalled evidence is missing the journey_id field")
	}

	snapData, err := json.MarshalIndent(snap, "", "  ")
	assertNoError(t, err, "marshal ledger snapshot")

	if err := os.MkdirAll("artifacts", 0o755); err != nil {
		t.Fatalf("create artifacts dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join("artifacts", "journey_traces.json"), data, 0o644); err != nil {
		t.Fatalf("write journey_traces.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join("artifacts", "ledger_snapshot.json"), snapData, 0o644); err != nil {
		t.Fatalf("write ledger_snapshot.json: %v", err)
	}
}