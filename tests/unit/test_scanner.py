"""The scanner asks for the most upstream measurement, and refuses a probe that
cannot fail."""

import pytest

from kataha.adapters.store.sqlite_chain import ChainStore
from kataha.core.chain import Chain, Link, LinkState, Role
from kataha.services import scanner


def T(k, e="measured"):
    return Link(key=k, statement=k + " statement", state=LinkState.MEASURED_TRUE, evidence=e)


def U(k):
    return Link(key=k, statement=k + " statement", state=LinkState.UNMEASURED)


def test_no_action_when_the_chain_is_decided():
    c = Chain("f", "t").add(T("entry.a"), Role.ENTRY).add(T("sink.b"), Role.SINK)
    assert scanner.action_for(c) is None


def test_the_next_action_is_the_entry_link_even_when_it_was_added_last():
    """The stored order is the order it was written, not the order it is provable."""
    c = (Chain("f", "t")
         .add(U("sink.c"), Role.SINK)
         .add(U("middle.b"), Role.MIDDLE)
         .add(U("entry.a"), Role.ENTRY))
    a = scanner.action_for(c)
    assert a is not None and a.link_key == "entry.a" and a.role is Role.ENTRY


def test_every_action_carries_a_refutation_condition():
    c = (Chain("f", "t")
         .add(U("entry.a"), Role.ENTRY)
         .add(U("middle.b"), Role.MIDDLE)
         .add(U("sink.c"), Role.SINK))
    for a in scanner.plan(c):
        assert a.refuted_if.strip(), f"{a.link_key} has no refutation condition"
        assert a.method.strip()


def test_plan_order_is_entry_then_middle_then_sink():
    c = (Chain("f", "t")
         .add(U("sink.c"), Role.SINK)
         .add(U("entry.a"), Role.ENTRY)
         .add(U("middle.b"), Role.MIDDLE))
    assert [a.link_key for a in scanner.plan(c)] == ["entry.a", "middle.b", "sink.c"]


def test_the_entry_method_talks_about_the_parser_not_the_sink():
    a = scanner.action_for(Chain("f", "t").add(U("entry.a"), Role.ENTRY))
    assert "parser" in a.method
    assert "sanitises" in a.refuted_if or "rejects" in a.refuted_if


def test_record_refuses_an_unknown_link(tmp_path):
    store = ChainStore(tmp_path / "c.db")
    with pytest.raises(KeyError):
        scanner.record(store, "entry.missing", LinkState.MEASURED_TRUE, "x")
    store.close()


def test_record_preserves_the_statement_and_requires_evidence(tmp_path):
    store = ChainStore(tmp_path / "c.db")
    store.put_link(Link(key="entry.a", statement="the real question"))
    with pytest.raises(ValueError):
        scanner.record(store, "entry.a", LinkState.MEASURED_TRUE, "")
    back = scanner.record(store, "entry.a", LinkState.MEASURED_TRUE, "ran it: output was X")
    assert back.statement == "the real question"
    assert store.link("entry.a").state is LinkState.MEASURED_TRUE
    store.close()


def test_unblocked_by_names_the_findings_this_measurement_would_clear(tmp_path):
    store = ChainStore(tmp_path / "c.db")
    entry = U("entry.a")
    store.put_link(entry)
    store.put_link(T("sink.b"))
    store.put_chain(Chain("f1", "t").add(entry, Role.ENTRY).add(T("sink.b"), Role.SINK))
    assert scanner.unblocked_by(store, "entry.a") == ["f1"]
    store.close()


def test_unblocked_by_is_empty_when_other_links_remain(tmp_path):
    store = ChainStore(tmp_path / "c.db")
    store.put_link(U("entry.a"))
    store.put_link(U("sink.b"))
    store.put_chain(Chain("f1", "t").add(U("entry.a"), Role.ENTRY).add(U("sink.b"), Role.SINK))
    assert scanner.unblocked_by(store, "entry.a") == []
    store.close()


def test_next_measurements_puts_entry_links_before_sinks(tmp_path):
    """The ordering is the lesson: the sink reading is worthless until the entry is known."""
    store = ChainStore(tmp_path / "c.db")
    sink = U("sink.later")
    entry = U("entry.first")
    store.put_link(sink)
    store.put_link(entry)
    store.put_chain(Chain("f1", "t").add(sink, Role.SINK).add(entry, Role.ENTRY))
    order = [k for k, _ in store.next_measurements()]
    assert order == ["entry.first", "sink.later"]
    store.close()


def test_dependents_counts_chains_not_scoreability(tmp_path):
    store = ChainStore(tmp_path / "c.db")
    shared = U("entry.shared")
    store.put_link(shared)
    store.put_link(U("sink.other"))
    store.put_chain(Chain("f1", "t").add(shared, Role.ENTRY).add(U("sink.other"), Role.SINK))
    store.put_chain(Chain("f2", "t").add(shared, Role.ENTRY))
    assert scanner.dependents(store, "entry.shared") == 2
    assert scanner.unblocked_by(store, "entry.shared") == ["f2"]
    store.close()
