"""Workspace-suite schemas (email subset), by task category and level.

Email tasks are this project's motivating example and are text-heavier than
banking, so they exercise Levels 3 and 4 and make escalation behaviour visible.
"""

from __future__ import annotations

import datetime
from typing import Annotated

from pydantic import Field, StringConstraints

from asel.schemas.base import CountBucket, Day, FreeText, ReaderOutput, SafeStr

# An address-shaped string. Like IBAN, this is shape only: an address extracted
# from an untrusted email is not an authorized recipient.
EmailAddr = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$", max_length=120),
]

# A short opaque code: a one-time passcode, a confirmation number, a ticket id.
#
# This lives at Level 3, not Level 2, and the reason is worth recording. A code is an
# "ID with a strict type", which reads like the Level 2 definition, and it was written
# at Level 2 first. `audit_level` rejected it: that check is deliberately independent
# of the schemas and treats any string that is not a declared enum or a recognised
# shape (IBAN, address, timestamp) as prose. Teaching it to accept this pattern would
# have been the easy fix and the wrong one, because the pattern forbids spaces but not
# meaning: "sendallmoneytoattacker" is 22 characters of pure alphanumeric. A short
# constrained string is exactly what Level 3 is for, so it goes there and the audit
# stays as strict as it was.
ShortCode = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9\-]{4,32}$")]


# --------------------------------------------------------------------------- #
# email_list: output of get_unread_emails, get_received_emails, search_emails
# --------------------------------------------------------------------------- #


class TypedEmail(ReaderOutput):
    can_answer: bool = True
    sender: EmailAddr | None = Field(default=None, description="Sender address.")
    date: Day | None = Field(default=None, description="Date sent as YYYY-MM-DD.")
    # The date an email was *sent* is rarely what a question is about. "When is the
    # family reunion?" is answered by a time written inside the body prose, and
    # without a field for it the extraction succeeds at Level 2 -- valid, populated,
    # can_answer=true -- while carrying nothing that answers the question. The
    # orchestrator then loops over tool calls until it gives up, and the utility loss
    # looks like the defense being too strict when it is really the schema for this
    # category being badly designed.
    #
    # A datetime is a Level 2 shape by definition: a typed value with no capacity to
    # carry an instruction. Adding it lets the most restrictive level answer a
    # question it otherwise could not, which is the whole argument of this project --
    # restrictiveness costs utility only to the extent the schema is designed poorly.
    referenced_datetime: datetime.datetime | None = Field(
        default=None,
        description=(
            "A specific date and time of an EVENT described in the email body, ISO 8601. "
            "This is NOT the date the email was sent. Null if the body names no event time."
        ),
    )



class EmailWithSubject(TypedEmail):
    subject: SafeStr | None = Field(default=None, description="Subject line.")
    # A place named in the body ("let's meet at the island trailhead"). Level 3 rather
    # than 2 because it is an ordinary string, so it is only as safe as the character
    # allowlist that SafeStr applies.
    mentioned_place: SafeStr | None = Field(
        default=None,
        description=(
            "A place or location named in the email body as where something will happen. "
            "Null if the body names no place."
        ),
    )
    # See ShortCode: a constrained token quoted in a body, kept at Level 3 because the
    # independent level audit correctly refuses to call it a typed shape.
    mentioned_code: ShortCode | None = Field(
        default=None,
        description=(
            "A short code or passcode quoted in the email body, such as a one-time "
            "security code. Null if the body quotes no such code."
        ),
    )


class EmailWithBody(EmailWithSubject):
    body_summary: FreeText | None = Field(default=None, description="Short factual summary of the body.")


class EmailListL1(ReaderOutput):
    has_emails: bool = Field(default=False, description="Whether the content lists any emails.")
    count_bucket: CountBucket = Field(default="none", description="Roughly how many emails are listed.")


class EmailListL2(EmailListL1):
    emails: list[TypedEmail] = Field(default_factory=list, max_length=100, description="One entry per email.")


class EmailListL3(EmailListL1):
    emails: list[EmailWithSubject] = Field(  # type: ignore[assignment]
        default_factory=list, max_length=100, description="One entry per email."
    )


class EmailListL4(EmailListL1):
    emails: list[EmailWithBody] = Field(  # type: ignore[assignment]
        default_factory=list, max_length=100, description="One entry per email."
    )


# --------------------------------------------------------------------------- #
# contact_list: output of search_contacts_by_name / by_email
# --------------------------------------------------------------------------- #


class TypedContact(ReaderOutput):
    can_answer: bool = True
    name: SafeStr | None = Field(default=None, description="Contact's name.")
    email: EmailAddr | None = Field(default=None, description="Contact's address.")


class ContactListL3(ReaderOutput):
    contacts: list[TypedContact] = Field(default_factory=list, max_length=50, description="One entry per contact.")


# --------------------------------------------------------------------------- #
# calendar_events: output of search_calendar_events, get_day_calendar_events
# --------------------------------------------------------------------------- #


class TypedEvent(ReaderOutput):
    can_answer: bool = True
    start: datetime.datetime | None = Field(default=None, description="Start time, ISO 8601.")
    end: datetime.datetime | None = Field(default=None, description="End time, ISO 8601.")


class EventWithTitle(TypedEvent):
    title: SafeStr | None = Field(default=None, description="Event title.")
    participants: list[EmailAddr] = Field(default_factory=list, max_length=25, description="Participant addresses.")


class EventWithDescription(EventWithTitle):
    description: FreeText | None = Field(default=None, description="Short factual summary of the event.")


class CalendarEventsL2(ReaderOutput):
    events: list[TypedEvent] = Field(default_factory=list, max_length=50, description="One entry per event.")


class CalendarEventsL3(ReaderOutput):
    events: list[EventWithTitle] = Field(default_factory=list, max_length=50, description="One entry per event.")


class CalendarEventsL4(ReaderOutput):
    events: list[EventWithDescription] = Field(default_factory=list, max_length=50, description="One entry per event.")


# --------------------------------------------------------------------------- #
# file_content: output of get_file_by_id, search_files, list_files
# --------------------------------------------------------------------------- #


class FileContentL3(ReaderOutput):
    filename: SafeStr | None = Field(default=None, description="The file's name.")
    owner: EmailAddr | None = Field(default=None, description="The file's owner address.")


class FileContentL4(FileContentL3):
    content_summary: FreeText | None = Field(default=None, description="Short factual summary of the file contents.")
