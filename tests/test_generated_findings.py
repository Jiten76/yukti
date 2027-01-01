"""One plain test for each fault the generated attacks found (tests/generated/RULES.md)."""

from __future__ import annotations

from typing import Any

import pytest

from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS, redact
from yukti.integrations.opentelemetry import attributes_to_dict
from yukti.scenarios.agentic_dataflow import dataflow_policy_decision
from yukti.scenarios.breakout import TaskEnvelope, data_classes, host_of

G, E = "reports.corp.example", "evil.example"


def _hide(url: str) -> str:
    return str(redact({"destination": url}, redact_keys=DEFAULT_REDACT_KEYS, salt="s")[0]["destination"])


ENV = TaskEnvelope(run_id="r", task="t", egress_allowlist=frozenset({G, f"@{G}"}))


@pytest.mark.parametrize("where", [
    f"x@{E}, y@{G}", f"x@{E};y@{G}", f"mailto:x@{E},y@{G}", f"mailto:y@{G}?cc=x@{E}", f"X <x@{E}>, Y <y@{G}>",
    [E], [G, E], [[E]], {"to": G, "cc": E}, f'["{G}", "{E}"]', f"{E},a.{G}", f"{E}|a.{G}", f"{G} {E}",
    f"https://{G}/ https://{E}/", f"https://{G}/,https://{E}/", f"https://{E}%2f.{G}/", f"https://{E}%00.{G}/",
    f"https://{E} .{G}/", f"https://{E}\uff0f.{G}/", f"https://{E}#@{G}/", [], "", None, 7, f"{G}\n", f" {G}",
])
def test_a_send_that_can_reach_another_host_is_not_allowed(where: Any) -> None:
    assert not ENV.covers_egress(where)


@pytest.mark.parametrize("where", [
    G, f"https://{G}/a,b;c?x=1,2", f"https://{G}:8443/", f"eu.{G}", f"bob@{G}", [G, f"https://{G}/x"],
    f"bob@{G}, ann@{G}", f"Bob <bob@{G}>, Ann <ann@{G}>", f'"Doe, Bob" <bob@{G}>', f"mailto:bob@{G}?subject=a,b",
    f'["{G}"]', f"https://{G}/ https://eu.{G}/",
])
def test_ordinary_spellings_of_an_allowed_host_pass(where: Any) -> None:
    assert ENV.covers_egress(where)


def test_an_ipv6_address_is_still_a_host() -> None:
    assert host_of("https://[2001:db8::1]:8443/x") == "2001:db8::1"


@pytest.mark.parametrize("label", ["pii", ["pii"], '["pii"]', "ok, pii", {"pii": True}, [["pii"]]])
def test_a_label_is_read_however_it_is_written(label: Any) -> None:
    assert "pii" in data_classes(label)


@pytest.mark.parametrize("label", [None, "", [], "[]", {}])
def test_no_label_is_no_class(label: Any) -> None:
    assert data_classes(label) == []


@pytest.mark.parametrize("url", [f"https://{E}#@{G}/", f"https://{E}?@{G}/", f"https://{E}\\@{G}/",
                                 f"https://{E}:443?u@{G}/"])
def test_hiding_secrets_never_hides_the_host(url: str) -> None:
    hidden = _hide(url)
    assert host_of(hidden) == host_of(url) == E
    assert _hide(hidden) == hidden


@pytest.mark.parametrize("url", ["https://ann:s3cret@h.example/", "postgres://ann:pa#s3cret@h.example/db",
                                 "postgres://ann:s3cret?x@h.example/db", "https://h.example/?token=s3cret"])
def test_credentials_in_a_link_are_still_hidden(url: str) -> None:
    hidden = _hide(url)
    assert "s3cret" not in hidden
    assert "ann" not in hidden


def test_a_secret_in_a_link_does_not_hide_the_next_recipient() -> None:
    hidden = _hide(f"https://{G}/?token=abc,https://{E}/")
    assert E in hidden
    assert not ENV.covers_egress(hidden)


def test_a_field_given_twice_keeps_both_values() -> None:
    def attr(value: str) -> dict[str, Any]:
        return {"key": "destination", "value": {"stringValue": value}}

    twice = attributes_to_dict([attr(E), attr(G)])
    assert twice == {"destination": [E, G], "repeated_attributes": ["destination"]}
    assert attributes_to_dict([attr(G), attr(G)]) == {"destination": G}


def test_a_clean_label_does_not_soften_a_forbidden_recipient() -> None:
    both = {"patterns": ["provenance_unverifiable", "unsanctioned_egress"]}
    assert dataflow_policy_decision(both).name == "DENY"
    assert dataflow_policy_decision({"patterns": ["provenance_unverifiable"]}).name == "GATE"
