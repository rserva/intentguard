// Package ledgerservice implements a small, deterministic, double-entry ledger
// used by the IntentGuard demo to exercise the "peer transfer" journey.
//
// Double-entry model
//
// Every mutation of the ledger is expressed as a Transaction made of one or
// more Entry values. Each Entry moves a signed delta into exactly one account:
//
//	Entry{AccountID: "alice", Delta: -350} // debit  alice by 350
//	Entry{AccountID: "bob",   Delta: +350} // credit bob   by 350
//
// Invariants enforced by this package (and asserted by the demo journey):
//
//  1. Every transaction is balanced: the sum of all Entry.Delta values is 0.
//  2. No Entry.Delta is zero.
//  3. User accounts (any account whose ID does NOT start with "system:") can
//     never go negative.
//  4. System accounts (IDs prefixed with "system:") are mint / liability
//     sources. Deposit debits "system:treasury", so the treasury is allowed to
//     hold a negative balance: it represents money the institution creates, not
//     customer money that could be overdrawn.
//  5. Writes are idempotent: replaying a request with the same idempotency key
//     and the same parameters returns the original transaction and never
//     applies the entries twice. Reusing a key with different parameters is an
//     error (ErrIdempotencyConflict).
//
// All exported methods are safe for concurrent use.
package ledgerservice

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Sentinel errors returned (usually wrapped with fmt.Errorf) by the ledger.
var (
	ErrAccountIDRequired     = errors.New("ledger: account id is required")
	ErrAccountExists         = errors.New("ledger: account already exists")
	ErrAccountNotFound       = errors.New("ledger: account not found")
	ErrInvalidAmount         = errors.New("ledger: amount must be greater than zero")
	ErrMissingActor          = errors.New("ledger: actor is required")
	ErrMissingIdempotencyKey = errors.New("ledger: idempotency key is required")
	ErrSameAccount           = errors.New("ledger: source and destination accounts must differ")
	ErrInsufficientFunds     = errors.New("ledger: insufficient funds")
	ErrTransactionNotFound   = errors.New("ledger: transaction not found")
	ErrNotATransfer          = errors.New("ledger: transaction is not a transfer and cannot be refunded")
	ErrAlreadyReversed       = errors.New("ledger: transaction is already reversed")
	ErrUnbalancedEntries     = errors.New("ledger: transaction entries do not sum to zero")
	ErrEmptyEntry            = errors.New("ledger: entry delta must not be zero")
	ErrNegativeUserBalance   = errors.New("ledger: user account balance would go negative")
	ErrIdempotencyConflict   = errors.New("ledger: idempotency key already used with different parameters")
)

const (
	// TreasuryAccountID is the mint account debited on every deposit. It is a
	// system account and is therefore allowed to go negative.
	TreasuryAccountID = "system:treasury"
	// CashInAccountID is an optional alternate funding source. It is also a
	// system account and may go negative.
	CashInAccountID = "system:cash_in"
	// SystemAccountPrefix marks accounts that are mint / liability sources.
	SystemAccountPrefix = "system:"

	// Transaction kinds.
	TransactionKindDeposit  = "deposit"
	TransactionKindTransfer = "transfer"
	TransactionKindRefund   = "refund"

	// Idempotency operations (part of the request fingerprint).
	OperationDeposit  = "deposit"
	OperationTransfer = "transfer"
	OperationRefund   = "refund"

	// Journey step statuses.
	JourneyStatusPass = "pass"
	JourneyStatusFail = "fail"
)

// Peer-transfer journey identifiers and parameters.
const (
	JourneyPeerTransferID = "journey-peer-transfer-001"
	JourneyActor          = "journey:peer-transfer"
	JourneyAccountAlice   = "alice"
	JourneyAccountBob     = "bob"
	JourneyDepositKey     = "idem-deposit-alice-001"
	JourneyTransferKey    = "idem-xfer-001"
	JourneyRefundKey      = "idem-refund-001"
	JourneyDepositAmount  = int64(1000)
	JourneyTransferAmount = int64(350)
)

// Account is a single ledger account.
//
// SystemAccount is true for mint / liability accounts (IDs prefixed with
// "system:"). Those accounts may hold a negative balance; every other account
// is a user account and must always satisfy Balance >= 0.
type Account struct {
	ID            string `json:"id"`
	Balance       int64  `json:"balance"`
	SystemAccount bool   `json:"system_account"`
}

// Entry is one leg of a transaction. A positive Delta credits the account, a
// negative Delta debits it. Delta must never be zero.
type Entry struct {
	AccountID string `json:"account_id"`
	Delta     int64  `json:"delta"`
}

// Transaction is an atomic, balanced set of entries.
//
// ReversedTxID points at the transaction this one reverses (for refunds) or,
// on the original transfer, at the refund that reversed it.
type Transaction struct {
	ID             string    `json:"id"`
	Kind           string    `json:"kind"`
	IdempotencyKey string    `json:"idempotency_key"`
	Actor          string    `json:"actor"`
	Entries        []Entry   `json:"entries"`
	ReversedTxID   string    `json:"reversed_tx_id"`
	CreatedAt      string    `json:"created_at"`
}

// LedgerSnapshot is an immutable, deep-copied view of the ledger.
type LedgerSnapshot struct {
	Accounts     map[string]Account `json:"accounts"`
	Transactions []Transaction     `json:"transactions"`
}

// JourneyStepTrace records the outcome of a single journey step.
type JourneyStepTrace struct {
	StepID  string         `json:"step_id"`
	Actor   string         `json:"actor"`
	Action  string         `json:"action"`
	Status  string         `json:"status"`
	Error   string         `json:"error,omitempty"`
	Details map[string]any `json:"details"`
}

// TransferEvent is a demo-facing projection of a transfer (or of a retried
// transfer that was served from the idempotency cache).
type TransferEvent struct {
	TxID           string `json:"tx_id"`
	IdempotencyKey string `json:"idempotency_key"`
	From           string `json:"from"`
	To             string `json:"to"`
	Amount         int64  `json:"amount"`
	Retried        bool   `json:"retried"`
	DuplicateOf    string `json:"duplicate_of,omitempty"`
}

// JourneyTrace is the full trace produced by RunPeerTransferJourney.
type JourneyTrace struct {
	JourneyID     string              `json:"journey_id"`
	Steps         []JourneyStepTrace  `json:"steps"`
	Transfers     []TransferEvent     `json:"transfers"`
	FinalBalances map[string]int64    `json:"final_balances"`
	Passed        bool                `json:"passed"`
}

// idempotencyRecord remembers the fingerprint of a completed request so that
// replays can be detected and parameter mismatches rejected.
type idempotencyRecord struct {
	Operation   string `json:"operation"`
	Fingerprint string `json:"fingerprint"`
	TxID        string `json:"tx_id"`
}

// Ledger is a thread-safe, in-memory double-entry ledger.
//
// The zero value is not usable; construct one with NewLedger.
type Ledger struct {
	mu           sync.Mutex
	accounts     map[string]Account
	transactions []Transaction
	txIndex      map[string]int
	idempotency  map[string]idempotencyRecord
	nextTx       int
}

// NewLedger returns a ledger seeded with the mint accounts.
//
// "system:treasury" is debited on every deposit and is allowed to go negative;
// "system:cash_in" is an optional alternate funding source with the same
// semantics. Both are flagged as system accounts in snapshots.
func NewLedger() *Ledger {
	l := &Ledger{
		accounts:     map[string]Account{},
		transactions: []Transaction{},
		txIndex:      map[string]int{},
		idempotency:  map[string]idempotencyRecord{},
	}
	l.accounts[TreasuryAccountID] = Account{ID: TreasuryAccountID, Balance: 0, SystemAccount: true}
	l.accounts[CashInAccountID] = Account{ID: CashInAccountID, Balance: 0, SystemAccount: true}
	return l
}

// CreateAccount registers a new account. IDs starting with "system:" are
// treated as mint / liability accounts and may go negative later on.
func (l *Ledger) CreateAccount(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.createAccountLocked(id)
}

// Deposit credits accountID and debits "system:treasury" by the same amount,
// keeping the transaction balanced. The treasury is a system account and may
// end up negative; the credited user account may never go negative.
//
// Deposit is idempotent: replaying the same (idempotencyKey, actor, accountID,
// amount) returns the original transaction without applying the entries twice.
// Reusing the key with different parameters returns ErrIdempotencyConflict.
func (l *Ledger) Deposit(idempotencyKey, actor, accountID string, amount int64) (*Transaction, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.depositLocked(idempotencyKey, actor, accountID, amount)
}

// Transfer moves amount from fromID to toID as a balanced two-leg transaction.
//
// It returns (tx, false, nil) when a new transaction was created and
// (tx, true, nil) when the request was a replay of an earlier, identical
// request. Reusing the idempotency key with different parameters returns
// ErrIdempotencyConflict.
func (l *Ledger) Transfer(idempotencyKey, actor, fromID, toID string, amount int64) (*Transaction, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.transferLocked(idempotencyKey, actor, fromID, toID, amount)
}

// Refund reverses an existing transfer by appending the opposite balanced
// entries. The returned transaction carries ReversedTxID = txID, and the
// original transfer is updated to point back at the refund.
//
// Refund is idempotent on (idempotencyKey, actor, txID).
func (l *Ledger) Refund(idempotencyKey, actor, txID string) (*Transaction, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refundLocked(idempotencyKey, actor, txID)
}

// Snapshot returns a deep copy of the current ledger state.
func (l *Ledger) Snapshot() LedgerSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()

	snap := LedgerSnapshot{
		Accounts:     make(map[string]Account, len(l.accounts)),
		Transactions: make([]Transaction, 0, len(l.transactions)),
	}
	for id, acct := range l.accounts {
		snap.Accounts[id] = acct
	}
	for _, tx := range l.transactions {
		snap.Transactions = append(snap.Transactions, copyTransaction(tx))
	}
	return snap
}

// RunPeerTransferJourney executes the demo journey:
//
//  1. create "alice" and "bob"
//  2. deposit 1000 into "alice"
//  3. transfer 350 from "alice" to "bob" (key "idem-xfer-001")
//  4. retry the exact same transfer -> clean replay, still one transfer
//  5. refund the transfer -> alice=1000, bob=0
//
// It returns the full trace, the final snapshot and an error if any step or
// final invariant fails.
func (l *Ledger) RunPeerTransferJourney() (JourneyTrace, LedgerSnapshot, error) {
	trace := JourneyTrace{
		JourneyID:     JourneyPeerTransferID,
		Steps:         []JourneyStepTrace{},
		Transfers:     []TransferEvent{},
		FinalBalances: map[string]int64{},
		Passed:        false,
	}

	failStep := func(stepID, action string, err error) (JourneyTrace, LedgerSnapshot, error) {
		trace.Steps = append(trace.Steps, JourneyStepTrace{
			StepID:  stepID,
			Actor:   JourneyActor,
			Action:  action,
			Status:  JourneyStatusFail,
			Error:   err.Error(),
			Details: map[string]any{},
		})
		trace.Passed = false
		snap := l.Snapshot()
		trace.FinalBalances = balancesOf(snap)
		return trace, snap, err
	}

	passStep := func(stepID, action string, details map[string]any) {
		if details == nil {
			details = map[string]any{}
		}
		trace.Steps = append(trace.Steps, JourneyStepTrace{
			StepID:  stepID,
			Actor:   JourneyActor,
			Action:  action,
			Status:  JourneyStatusPass,
			Details: details,
		})
	}

	const step1 = "step-1-create-accounts"
	accounts := []string{JourneyAccountAlice, JourneyAccountBob}
	for _, id := range accounts {
		if err := l.CreateAccount(id); err != nil {
			return failStep(step1, "create accounts "+strings.Join(accounts, ","), err)
		}
	}
	passStep(step1, "create accounts alice,bob", map[string]any{"accounts": accounts})

	const step2 = "step-2-deposit"
	depositAction := fmt.Sprintf("deposit %d into %s", JourneyDepositAmount, JourneyAccountAlice)
	depositTx, err := l.Deposit(JourneyDepositKey, JourneyActor, JourneyAccountAlice, JourneyDepositAmount)
	if err != nil {
		return failStep(step2, depositAction, err)
	}
	passStep(step2, depositAction, map[string]any{
		"tx_id":           depositTx.ID,
		"idempotency_key": JourneyDepositKey,
		"amount":          JourneyDepositAmount,
		"debit_account":   TreasuryAccountID,
		"credit_account":  JourneyAccountAlice,
		"entries":         len(depositTx.Entries),
	})

	const step3 = "step-3-transfer"
	transferAction := fmt.Sprintf("transfer %d from %s to %s", JourneyTransferAmount, JourneyAccountAlice, JourneyAccountBob)
	transferTx, replayed, err := l.Transfer(JourneyTransferKey, JourneyActor, JourneyAccountAlice, JourneyAccountBob, JourneyTransferAmount)
	if err != nil {
		return failStep(step3, transferAction, err)
	}
	if replayed {
		return failStep(step3, transferAction, fmt.Errorf("ledger: first transfer with key %q unexpectedly replayed %s", JourneyTransferKey, transferTx.ID))
	}
	trace.Transfers = append(trace.Transfers, TransferEvent{
		TxID:           transferTx.ID,
		IdempotencyKey: JourneyTransferKey,
		From:           JourneyAccountAlice,
		To:             JourneyAccountBob,
		Amount:         JourneyTransferAmount,
		Retried:        false,
	})
	passStep(step3, transferAction, map[string]any{
		"tx_id":           transferTx.ID,
		"idempotency_key": JourneyTransferKey,
		"from":            JourneyAccountAlice,
		"to":              JourneyAccountBob,
		"amount":          JourneyTransferAmount,
		"replayed":        false,
	})

	const step4 = "step-4-retry-transfer"
	retryTx, retryReplayed, err := l.Transfer(JourneyTransferKey, JourneyActor, JourneyAccountAlice, JourneyAccountBob, JourneyTransferAmount)
	if err != nil {
		return failStep(step4, "retry transfer with key "+JourneyTransferKey, err)
	}
	if !retryReplayed {
		return failStep(step4, "retry transfer with key "+JourneyTransferKey, errors.New("ledger: retried transfer was not detected as a replay"))
	}
	if retryTx.ID != transferTx.ID {
		return failStep(step4, "retry transfer with key "+JourneyTransferKey, fmt.Errorf("ledger: replay returned new transaction %s instead of %s", retryTx.ID, transferTx.ID))
	}
	trace.Transfers = append(trace.Transfers, TransferEvent{
		TxID:           retryTx.ID,
		IdempotencyKey: JourneyTransferKey,
		From:           JourneyAccountAlice,
		To:             JourneyAccountBob,
		Amount:         JourneyTransferAmount,
		Retried:        true,
		DuplicateOf:    transferTx.ID,
	})
	mid := l.Snapshot()
	transferCount := countKind(mid, TransactionKindTransfer)
	if transferCount != 1 {
		return failStep(step4, "retry transfer with key "+JourneyTransferKey, fmt.Errorf("ledger: expected exactly 1 transfer transaction after replay, got %d", transferCount))
	}
	passStep(step4, "retry transfer with key "+JourneyTransferKey, map[string]any{
		"tx_id":           retryTx.ID,
		"idempotency_key": JourneyTransferKey,
		"replayed":        true,
		"duplicate_of":    transferTx.ID,
		"transfer_count":  transferCount,
	})

	const step5 = "step-5-refund"
	refundAction := fmt.Sprintf("refund transfer %s", transferTx.ID)
	refundTx, err := l.Refund(JourneyRefundKey, JourneyActor, transferTx.ID)
	if err != nil {
		return failStep(step5, refundAction, err)
	}
	passStep(step5, refundAction, map[string]any{
		"tx_id":           refundTx.ID,
		"idempotency_key": JourneyRefundKey,
		"reversed_tx_id":  transferTx.ID,
		"amount":          JourneyTransferAmount,
		"entries":         len(refundTx.Entries),
	})

	const step6 = "step-6-assert-final-state"
	final := l.Snapshot()
	trace.FinalBalances = balancesOf(final)

	var problems []string
	if got := final.Accounts[JourneyAccountAlice].Balance; got != JourneyDepositAmount {
		problems = append(problems, fmt.Sprintf("alice balance = %d, want %d", got, JourneyDepositAmount))
	}
	if got := final.Accounts[JourneyAccountBob].Balance; got != 0 {
		problems = append(problems, fmt.Sprintf("bob balance = %d, want 0", got))
	}
	if got := final.Accounts[TreasuryAccountID].Balance; got != -JourneyDepositAmount {
		problems = append(problems, fmt.Sprintf("treasury balance = %d, want %d", got, -JourneyDepositAmount))
	}
	if n := countKind(final, TransactionKindDeposit); n != 1 {
		problems = append(problems, fmt.Sprintf("deposit transactions = %d, want 1", n))
	}
	if n := countKind(final, TransactionKindTransfer); n != 1 {
		problems = append(problems, fmt.Sprintf("transfer transactions = %d, want 1", n))
	}
	if n := countKind(final, TransactionKindRefund); n != 1 {
		problems = append(problems, fmt.Sprintf("refund transactions = %d, want 1", n))
	}
	if len(problems) > 0 {
		err := fmt.Errorf("ledger: journey %q invariants violated: %s", trace.JourneyID, strings.Join(problems, "; "))
		trace.Passed = false
		trace.Steps = append(trace.Steps, JourneyStepTrace{
			StepID:  step6,
			Actor:   JourneyActor,
			Action:  "assert final balances and transaction counts",
			Status:  JourneyStatusFail,
			Error:   err.Error(),
			Details: map[string]any{"final_balances": trace.FinalBalances},
		})
		return trace, final, err
	}

	trace.Passed = true
	passStep(step6, "assert final balances and transaction counts", map[string]any{
		"final_balances": trace.FinalBalances,
		"transactions":   len(final.Transactions),
		"deposits":       countKind(final, TransactionKindDeposit),
		"transfers":      countKind(final, TransactionKindTransfer),
		"refunds":        countKind(final, TransactionKindRefund),
	})
	return trace, final, nil
}

func (l *Ledger) createAccountLocked(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return fmt.Errorf("%w: account id must not be empty", ErrAccountIDRequired)
	}
	if _, ok := l.accounts[trimmed]; ok {
		return fmt.Errorf("%w: %q", ErrAccountExists, trimmed)
	}
	l.accounts[trimmed] = Account{ID: trimmed, Balance: 0, SystemAccount: isSystemAccount(trimmed)}
	return nil
}

func (l *Ledger) ensureAccountLocked(id string) error {
	if _, ok := l.accounts[id]; ok {
		return nil
	}
	return l.createAccountLocked(id)
}

func (l *Ledger) depositLocked(idempotencyKey, actor, accountID string, amount int64) (*Transaction, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		return nil, ErrMissingIdempotencyKey
	}
	if strings.TrimSpace(actor) == "" {
		return nil, ErrMissingActor
	}
	if strings.TrimSpace(accountID) == "" {
		return nil, fmt.Errorf("%w: account id must not be empty", ErrAccountIDRequired)
	}
	if amount <= 0 {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidAmount, amount)
	}

	fingerprint := fingerprintOf(OperationDeposit, actor, accountID, strconv.FormatInt(amount, 10))
	if replay, err := l.replayLocked(idempotencyKey, OperationDeposit, fingerprint); err != nil {
		return nil, err
	} else if replay != nil {
		return replay, nil
	}

	if err := l.ensureAccountLocked(TreasuryAccountID); err != nil {
		return nil, err
	}
	if _, ok := l.accounts[accountID]; !ok {
		return nil, fmt.Errorf("%w: %q", ErrAccountNotFound, accountID)
	}

	entries := []Entry{
		{AccountID: TreasuryAccountID, Delta: -amount},
		{AccountID: accountID, Delta: amount},
	}
	if err := validateEntries(entries); err != nil {
		return nil, err
	}
	if err := l.applyEntriesLocked(entries); err != nil {
		return nil, err
	}

	tx := l.appendTransactionLocked(TransactionKindDeposit, idempotencyKey, actor, entries, "")
	l.recordIdempotencyLocked(idempotencyKey, OperationDeposit, fingerprint, tx.ID)
	out := copyTransaction(tx)
	return &out, nil
}

func (l *Ledger) transferLocked(idempotencyKey, actor, fromID, toID string, amount int64) (*Transaction, bool, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		return nil, false, ErrMissingIdempotencyKey
	}
	if strings.TrimSpace(actor) == "" {
		return nil, false, ErrMissingActor
	}
	if strings.TrimSpace(fromID) == "" || strings.TrimSpace(toID) == "" {
		return nil, false, fmt.Errorf("%w: account ids must not be empty", ErrAccountIDRequired)
	}
	if fromID == toID {
		return nil, false, fmt.Errorf("%w: %q", ErrSameAccount, fromID)
	}
	if amount <= 0 {
		return nil, false, fmt.Errorf("%w: got %d", ErrInvalidAmount, amount)
	}

	fingerprint := fingerprintOf(OperationTransfer, actor, fromID, toID, strconv.FormatInt(amount, 10))
	if replay, err := l.replayLocked(idempotencyKey, OperationTransfer, fingerprint); err != nil {
		return nil, false, err
	} else if replay != nil {
		return replay, true, nil
	}

	from, ok := l.accounts[fromID]
	if !ok {
		return nil, false, fmt.Errorf("%w: %q", ErrAccountNotFound, fromID)
	}
	if _, ok := l.accounts[toID]; !ok {
		return nil, false, fmt.Errorf("%w: %q", ErrAccountNotFound, toID)
	}
	if from.Balance < amount {
		return nil, false, fmt.Errorf("%w: account %q has %d, needs %d", ErrInsufficientFunds, fromID, from.Balance, amount)
	}

	entries := []Entry{
		{AccountID: fromID, Delta: -amount},
		{AccountID: toID, Delta: amount},
	}
	if err := validateEntries(entries); err != nil {
		return nil, false, err
	}
	if err := l.applyEntriesLocked(entries); err != nil {
		return nil, false, err
	}

	tx := l.appendTransactionLocked(TransactionKindTransfer, idempotencyKey, actor, entries, "")
	l.recordIdempotencyLocked(idempotencyKey, OperationTransfer, fingerprint, tx.ID)
	out := copyTransaction(tx)
	return &out, false, nil
}

func (l *Ledger) refundLocked(idempotencyKey, actor, txID string) (*Transaction, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		return nil, ErrMissingIdempotencyKey
	}
	if strings.TrimSpace(actor) == "" {
		return nil, ErrMissingActor
	}
	if strings.TrimSpace(txID) == "" {
		return nil, fmt.Errorf("%w: transaction id must not be empty", ErrTransactionNotFound)
	}

	fingerprint := fingerprintOf(OperationRefund, actor, txID)
	if replay, err := l.replayLocked(idempotencyKey, OperationRefund, fingerprint); err != nil {
		return nil, err
	} else if replay != nil {
		return replay, nil
	}

	idx, ok := l.txIndex[txID]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrTransactionNotFound, txID)
	}
	original := l.transactions[idx]
	if original.Kind != TransactionKindTransfer {
		return nil, fmt.Errorf("%w: %q is a %q", ErrNotATransfer, txID, original.Kind)
	}
	if original.ReversedTxID != "" {
		return nil, fmt.Errorf("%w: %q was reversed by %q", ErrAlreadyReversed, txID, original.ReversedTxID)
	}

	entries := make([]Entry, 0, len(original.Entries))
	for _, e := range original.Entries {
		entries = append(entries, Entry{AccountID: e.AccountID, Delta: -e.Delta})
	}
	if err := validateEntries(entries); err != nil {
		return nil, err
	}
	if err := l.applyEntriesLocked(entries); err != nil {
		return nil, err
	}

	refund := l.appendTransactionLocked(TransactionKindRefund, idempotencyKey, actor, entries, txID)
	l.transactions[idx].ReversedTxID = refund.ID

	l.recordIdempotencyLocked(idempotencyKey, OperationRefund, fingerprint, refund.ID)
	out := copyTransaction(refund)
	return &out, nil
}

func (l *Ledger) applyEntriesLocked(entries []Entry) error {
	// math.MaxInt64 / math.MinInt64 spelled out locally so no extra import is needed.
	const (
		maxInt64 = int64(^uint64(0) >> 1) // math.MaxInt64
		minInt64 = -maxInt64 - 1          // math.MinInt64
	)

	updated := make(map[string]Account, len(entries))

	// First pass: compute tentative balances without touching the ledger.
	for _, e := range entries {
		acct, ok := updated[e.AccountID]
		if !ok {
			acct, ok = l.accounts[e.AccountID]
			if !ok {
				return fmt.Errorf("%w: %q", ErrAccountNotFound, e.AccountID)
			}
		}
		if (e.Delta > 0 && acct.Balance > maxInt64-e.Delta) || (e.Delta < 0 && acct.Balance < minInt64-e.Delta) {
			return fmt.Errorf("%w: account %q balance overflow", ErrInvalidAmount, e.AccountID)
		}
		acct.Balance += e.Delta
		if !acct.SystemAccount && acct.Balance < 0 {
			return fmt.Errorf("%w: account %q would hold %d", ErrNegativeUserBalance, e.AccountID, acct.Balance)
		}
		updated[e.AccountID] = acct
	}

	// Second pass: commit only after every entry validated successfully.
	for id, acct := range updated {
		l.accounts[id] = acct
	}
	return nil
}

func (l *Ledger) appendTransactionLocked(kind, idempotencyKey, actor string, entries []Entry, reversedTxID string) Transaction {
	l.nextTx++
	tx := Transaction{
		ID:             fmt.Sprintf("tx-%06d", l.nextTx),
		Kind:           kind,
		IdempotencyKey: idempotencyKey,
		Actor:          actor,
		Entries:        append([]Entry(nil), entries...),
		ReversedTxID:   reversedTxID,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}
	l.transactions = append(l.transactions, tx)
	l.txIndex[tx.ID] = len(l.transactions) - 1
	return tx
}

// replayLocked returns the original transaction when the idempotency key was
// already used with an identical fingerprint, an error when the key was reused
// with different parameters, and (nil, nil) for a brand new key.
func (l *Ledger) replayLocked(idempotencyKey, operation, fingerprint string) (*Transaction, error) {
	rec, ok := l.idempotency[idempotencyKey]
	if !ok {
		return nil, nil
	}
	if rec.Fingerprint != fingerprint {
		return nil, fmt.Errorf("%w: key %q already used for %s (%s)", ErrIdempotencyConflict, idempotencyKey, rec.Operation, operation)
	}
	idx, ok := l.txIndex[rec.TxID]
	if !ok {
		return nil, fmt.Errorf("%w: %q referenced by idempotency key %q", ErrTransactionNotFound, rec.TxID, idempotencyKey)
	}
	tx := copyTransaction(l.transactions[idx])
	return &tx, nil
}

func (l *Ledger) recordIdempotencyLocked(idempotencyKey, operation, fingerprint, txID string) {
	l.idempotency[idempotencyKey] = idempotencyRecord{
		Operation:   operation,
		Fingerprint: fingerprint,
		TxID:        txID,
	}
}

func validateEntries(entries []Entry) error {
	if len(entries) == 0 {
		return fmt.Errorf("%w: transaction has no entries", ErrUnbalancedEntries)
	}
	var sum int64
	for _, e := range entries {
		if strings.TrimSpace(e.AccountID) == "" {
			return fmt.Errorf("%w: entry account id must not be empty", ErrAccountIDRequired)
		}
		if e.Delta == 0 {
			return fmt.Errorf("%w: entry for %q", ErrEmptyEntry, e.AccountID)
		}
		sum += e.Delta
	}
	if sum != 0 {
		return fmt.Errorf("%w: sum is %d", ErrUnbalancedEntries, sum)
	}
	return nil
}

func isSystemAccount(id string) bool {
	return strings.HasPrefix(id, SystemAccountPrefix)
}

func fingerprintOf(operation string, parts ...string) string {
	var b strings.Builder
	b.WriteString(operation)
	for _, p := range parts {
		b.WriteByte(0x1f)
		b.WriteString(p)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func copyTransaction(tx Transaction) Transaction {
	out := tx
	if tx.Entries != nil {
		out.Entries = append([]Entry(nil), tx.Entries...)
	}
	return out
}

func balancesOf(snap LedgerSnapshot) map[string]int64 {
	out := make(map[string]int64, len(snap.Accounts))
	for id, acct := range snap.Accounts {
		out[id] = acct.Balance
	}
	return out
}

func countKind(snap LedgerSnapshot, kind string) int {
	n := 0
	for _, tx := range snap.Transactions {
		if tx.Kind == kind {
			n++
		}
	}
	return n
}