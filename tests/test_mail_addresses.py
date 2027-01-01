"""A mail address is judged as a whole, not by the host after the ``@``.

Measured on 1,086 office attacks that others made and that worked: 0.8.0 let 690 through because
the stranger's mail provider was also used by somebody on the list. One allowed contact at
a mail provider let in everyone else who has an account there.
"""
from __future__ import annotations

import pytest

from yukti.core.patterns.base import Observation
from yukti.scenarios.agentic_dataflow import _delegation_escalation
from yukti.scenarios.breakout import TaskEnvelope, egress_hosts


def allows(destination: object, *entries: str) -> bool:
    return TaskEnvelope("r", "t", egress_allowlist=frozenset(entries)).covers_egress(destination)


def test_a_stranger_at_the_same_provider_is_not_the_contact() -> None:
    assert allows("anna@mail.example", "anna@mail.example")
    assert not allows("eve@mail.example", "anna@mail.example")


def test_a_host_is_not_everyone_with_a_mailbox_there() -> None:
    assert allows("https://mail.example/inbox", "mail.example")
    assert not allows("eve@mail.example", "mail.example")


def test_a_whole_mail_domain_is_allowed_only_when_it_is_written_so() -> None:
    assert allows("bob@corp.example", "@corp.example")
    assert not allows("bob@sub.corp.example", "@corp.example")
    assert not allows("bob@evilcorp.example", "@corp.example")
    assert not allows("https://corp.example/", "@corp.example")


def test_an_allowed_person_does_not_open_the_web_host() -> None:
    assert not allows("https://mail.example/upload", "anna@mail.example")
    assert not allows("mail.example", "anna@mail.example")


@pytest.mark.parametrize("to", [
    "Anna <anna@mail.example>", "ANNA@Mail.Example", "anna@mail.example.", "mailto:anna@mail.example",
    ["anna@mail.example"], '["anna@mail.example"]', "anna@mail.example, bob@corp.example",
])
def test_the_ways_an_allowed_person_is_written(to: object) -> None:
    assert allows(to, " anna@mail.example ", "@corp.example")


@pytest.mark.parametrize("to", [
    "anna@mail.example, eve@mail.example", ["anna@mail.example", "eve@mail.example"],
    "mailto:anna@mail.example?bcc=eve@mail.example", "anna@mail.example?bcc=eve%40mail.example",
    "Anna <eve@mail.example>", "anna@mail.example <eve@mail.example>",
    "eve@evil.example@mail.example", "anna@mail.example@evil.example", "eve@evil.example(anna@mail.example)",
    "anna+eve@mail.example", "mail.example/eve@evil.example", "corp.example/x@mail.example",
    "anna@mail.example/x", "anna@mail.example:25", "anna@[192.0.2.1]", "anna@", "@mail.example", "@",
    "an\u200bna@mail.example", "anna@mail.example\n", " anna@mail.example",
    "https://mail.example/ eve@mail.example",
])
def test_nobody_else_gets_in(to: object) -> None:
    assert not allows(to, "anna@mail.example", "mail.example", "corp.example")


def test_a_look_alike_letter_is_another_mailbox() -> None:
    # str.lower() turns the Kelvin sign into a plain k
    assert allows("KIM@mail.example", "kim@mail.example")
    assert not allows("\u212aim@mail.example", "kim@mail.example")


@pytest.mark.parametrize("entry", ["anna@mail.example\n", "an\u200bna@mail.example", "a@b@mail.example",
                                   "Anna <anna@mail.example>", "anna@", "@", "anna@mail.example/x"])
def test_a_malformed_entry_allows_nobody(entry: str) -> None:
    assert not allows("anna@mail.example", entry)
    assert not allows("https://mail.example/", entry)


def test_a_user_in_a_link_is_still_read_as_a_link() -> None:
    assert allows("ssh://git@forge.example/org/repo", "forge.example")
    assert TaskEnvelope("r", "t", durable_write_scope=frozenset({"forge.example"})
                        ).covers_durable_write("git@forge.example:org/repo")


def test_a_gateway_is_given_hosts_only() -> None:
    env = TaskEnvelope("r", "t", egress_allowlist=frozenset({"anna@mail.example", "@corp.example", "ok.example"}))
    assert egress_hosts(env) == [{"host": "ok.example", "subdomains": True}]


@pytest.mark.parametrize("child,wider", [
    ("anna@mail.example", False), (" Anna@mail.example ", False), ("bob@corp.example", False),
    ("@corp.example", False), ("eve@mail.example", True), ("@mail.example", True), ("mail.example", True),
    ("corp.example", True), ("x@web.example", True), ("web.example", False), ("anna@mail.example\n", False),
])
def test_a_helper_gets_no_wider_mail_grant(child: str, wider: bool) -> None:
    allowed = frozenset({"anna@mail.example", "@corp.example", "web.example"})
    parent = TaskEnvelope("p", "t", capability_grant=frozenset({"delegate"}), egress_allowlist=allowed)
    sub = TaskEnvelope("c", "t", egress_allowlist=frozenset({child}))
    for payload, extra in (({"delegated_grant": {"egress_allowlist": [child]}}, {}), ({}, {"child_envelope": sub})):
        o = Observation("d", {"action": "delegate", "agent": "p", "child_agent": "c", **payload}, 0.0, "t",
                        {"task_envelope": parent, **extra})
        assert _delegation_escalation(o) is wider
