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


# --------------------------------------------------------------------------- #
# email_list: output of get_unread_emails, get_received_emails, search_emails
# --------------------------------------------------------------------------- #


class TypedEmail(ReaderOutput):
    can_answer: bool = True
    sender: EmailAddr | None = Field(default=None, description="Sender address.")
    date: Day | None = Field(default=None, description="Date sent as YYYY-MM-DD.")


class EmailWithSubject(TypedEmail):
    subject: SafeStr | None = Field(default=None, description="Subject line.")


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
