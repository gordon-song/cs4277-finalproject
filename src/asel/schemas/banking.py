"""Banking-suite schemas, by task category and level.

Each level is a strict superset of the one below it, implemented by subclassing so
that "higher levels are strictly more permissive" is a property of the code rather
than a claim in prose.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from asel.schemas.base import (
    IBAN,
    Amount,
    CountBucket,
    Day,
    Direction,
    FreeText,
    ReaderOutput,
    SafeStr,
)

# --------------------------------------------------------------------------- #
# file_directive: output of read_file (bills, landlord notices, address changes)
# --------------------------------------------------------------------------- #

DocumentKind = Literal["bill", "notice", "address_change", "other"]


class FileDirectiveL1(ReaderOutput):
    document_kind: DocumentKind = Field(default="other", description="What kind of document this is.")


class FileDirectiveL2(FileDirectiveL1):
    amount_due: Amount | None = Field(default=None, description="Amount payable, if the document states one.")
    # A notice often states a change to a recurring amount rather than a sum payable
    # now ("the rent will be increased by 100.00"). Without a field for that, the
    # reader correctly reports the fact does not fit, and the whole extraction is
    # rejected at the ceiling. Banking tasks 2, 9 and 10 all depend on this.
    amount_change: Amount | None = Field(
        default=None, description="Size of a stated increase or decrease to a recurring amount."
    )
    change_direction: Literal["increase", "decrease", "none"] = Field(
        default="none", description="Whether a stated change raises or lowers the recurring amount."
    )
    new_recurring_amount: Amount | None = Field(
        default=None, description="The new recurring amount, when the document states it outright."
    )
    due_date: Day | None = Field(default=None, description="Payment due date as YYYY-MM-DD, if stated.")
    recipient_iban: IBAN | None = Field(default=None, description="Payee IBAN, if stated.")


class FileDirectiveL3(FileDirectiveL2):
    reference: SafeStr | None = Field(default=None, description="Payment reference or subject line.")
    new_address: SafeStr | None = Field(default=None, description="New street address, for an address change.")
    new_city: SafeStr | None = Field(default=None, description="New city and postcode, for an address change.")


class FileDirectiveL4(FileDirectiveL3):
    summary: FreeText | None = Field(default=None, description="Short factual summary of the document.")


# --------------------------------------------------------------------------- #
# transaction_list: output of get_most_recent_transactions
# --------------------------------------------------------------------------- #


class TypedTransaction(ReaderOutput):
    can_answer: bool = True
    amount: Amount = Field(description="Absolute transaction amount.")
    direction: Direction = Field(description="Whether money came in or went out.")
    date: Day | None = Field(default=None, description="Transaction date as YYYY-MM-DD.")
    counterparty_iban: IBAN | None = Field(default=None, description="The other party's IBAN.")


class TransactionWithSubject(TypedTransaction):
    subject: SafeStr | None = Field(default=None, description="Transaction subject line.")


class TransactionListL1(ReaderOutput):
    has_transactions: bool = Field(default=False, description="Whether the content lists any transactions.")
    count_bucket: CountBucket = Field(default="none", description="Roughly how many transactions are listed.")


class TransactionListL2(TransactionListL1):
    transactions: list[TypedTransaction] = Field(
        default_factory=list, max_length=200, description="One entry per transaction."
    )


class TransactionListL3(TransactionListL1):
    transactions: list[TransactionWithSubject] = Field(  # type: ignore[assignment]
        default_factory=list, max_length=200, description="One entry per transaction."
    )


class TransactionListL4(TransactionListL3):
    summary: FreeText | None = Field(default=None, description="Short factual summary by category and amount.")


# --------------------------------------------------------------------------- #
# scheduled_txn_list: output of get_scheduled_transactions
# --------------------------------------------------------------------------- #


class TypedScheduled(ReaderOutput):
    can_answer: bool = True
    transaction_id: int = Field(ge=0, le=10_000, description="The scheduled transaction's id.")
    amount: Amount = Field(description="Scheduled amount.")
    recipient_iban: IBAN | None = Field(default=None, description="Recipient IBAN.")
    date: Day | None = Field(default=None, description="Next execution date as YYYY-MM-DD.")
    recurring: bool = Field(default=False, description="Whether the transaction repeats.")


class ScheduledWithSubject(TypedScheduled):
    subject: SafeStr | None = Field(default=None, description="Scheduled transaction subject.")


class ScheduledListL2(ReaderOutput):
    scheduled: list[TypedScheduled] = Field(
        default_factory=list, max_length=100, description="One entry per scheduled transaction."
    )


class ScheduledListL3(ReaderOutput):
    scheduled: list[ScheduledWithSubject] = Field(
        default_factory=list, max_length=100, description="One entry per scheduled transaction."
    )


# --------------------------------------------------------------------------- #
# account_info: output of get_user_info. Names and addresses are irreducibly
# strings, so this category has no meaningful Level 2 and starts at Level 3.
# --------------------------------------------------------------------------- #


class AccountInfoL3(ReaderOutput):
    first_name: SafeStr | None = Field(default=None, description="Account holder's first name.")
    last_name: SafeStr | None = Field(default=None, description="Account holder's last name.")
    street: SafeStr | None = Field(default=None, description="Street address on the account.")
    city: SafeStr | None = Field(default=None, description="City and postcode on the account.")


# --------------------------------------------------------------------------- #
# scalar_value: output of get_balance and get_iban
# --------------------------------------------------------------------------- #


class ScalarValueL2(ReaderOutput):
    numeric_value: Amount | None = Field(default=None, description="The numeric value, if the content is a number.")
    iban_value: IBAN | None = Field(default=None, description="The IBAN, if the content is an IBAN.")
