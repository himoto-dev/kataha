"""The gate, and the two real findings it would have stopped.

The first half tests the type. The second half reconstructs the two reports that
were closed Informative and asserts that neither could have carried the vector it
was filed with. Those are regression tests for a mistake that cost two reports.
"""

import pytest

from kataha.adapters.store.sqlite_chain import ChainStore
from kataha.core.chain import Chain, Link, LinkState, Role


def T(key, statement="s", evidence="measured"):
    return Link(key=key, statement=statement, state=LinkState.MEASURED_TRUE, evidence=evidence)


def F(key, statement="s", evidence="measured"):
    return Link(key=key, statement=statement, state=LinkState.MEASURED_FALSE, evidence=evidence)


def U(key, statement="s"):
    return Link(key=key, statement=statement, state=LinkState.UNMEASURED)


# -- the type ------------------------------------------------------------

def test_a_decided_link_needs_evidence():
    with pytest.raises(ValueError, match="decided without evidence"):
        Link(key="entry.x", statement="s", state=LinkState.MEASURED_TRUE)


def test_an_unmeasured_link_cannot_carry_evidence():
    with pytest.raises(ValueError, match="unmeasured but carries evidence"):
        Link(key="entry.x", statement="s", state=LinkState.UNMEASURED, evidence="looked" )


def test_an_empty_chain_cannot_be_scored():
    ok, why = Chain("f", "t").scoreable()
    assert not ok and "no links" in why


def test_a_complete_chain_is_scoreable():
    c = Chain("f", "t").add(T("entry.a"), Role.ENTRY).add(T("sink.b"), Role.SINK)
    assert c.complete
    assert c.scoreable() == (True, "")


def test_one_false_link_breaks_the_chain():
    c = Chain("f", "t").add(T("entry.a"), Role.ENTRY).add(F("sink.b"), Role.SINK)
    ok, why = c.scoreable()
    assert not ok and "broken at: sink.b" in why


def test_blocking_is_ordered_entry_first():
    c = (Chain("f", "t")
         .add(U("sink.c"), Role.SINK)
         .add(U("middle.b"), Role.MIDDLE)
         .add(U("entry.a"), Role.ENTRY))
    assert [cl.link.key for cl in c.blocking] == ["entry.a", "middle.b", "sink.c"]


# -- the two reports that were closed Informative -------------------------

def test_932003_would_have_been_refused():
    """The kChat chain: thirteen claims held, the entry route did not get measured.

    The record said so in not_established and was filed as 9.6 anyway:
    AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H.
    """
    c = (Chain("kchat-chain-foreign-page-to-rce", "foreign page to RCE")
         .add(U("entry.foreign-page-reaches-server-view",
                "the route by which a foreign page reaches the server view"), Role.ENTRY)
         .add(T("middle.preload-token-no-sender-check"), Role.MIDDLE)
         .add(T("middle.will-navigate-allows-foreign-origin"), Role.MIDDLE)
         .add(T("middle.no-will-redirect-on-server-view"), Role.MIDDLE)
         .add(T("sink.call-window-node-integration"), Role.SINK))
    ok, why = c.scoreable()
    assert not ok
    assert "entry.foreign-page-reaches-server-view" in why


def test_932090_would_have_been_refused():
    """The kDrive chain: the sink was measured, the name that reaches it was not.

    Filed as AV:N/AC:H/PR:N. The vendor closed it by showing the backend turns a
    slash into a colon, so the hostile name can never appear in a listing -- which
    is exactly what the record had listed as unmeasured.
    """
    c = (Chain("kdrive-macos-remote-name-removeall", "remote name to removeAll")
         .add(U("entry.name-with-slash-reaches-listing",
                "whether the server accepts a name containing a slash or dot-dot"), Role.ENTRY)
         .add(T("middle.join-is-not-operator-slash"), Role.MIDDLE)
         .add(T("middle.remove-all-targets-joined-path"), Role.MIDDLE)
         .add(T("sink.remove-all-follows-path"), Role.SINK))
    ok, why = c.scoreable()
    assert not ok
    assert "entry.name-with-slash-reaches-listing" in why


def test_the_same_chain_is_scoreable_once_the_entry_is_measured():
    """The gate is not a ban. It asks for the measurement, and accepts it."""
    c = (Chain("f", "t")
         .add(T("entry.name-with-slash-reaches-listing"), Role.ENTRY)
         .add(T("sink.remove-all-follows-path"), Role.SINK))
    assert c.scoreable() == (True, "")


# -- the store -----------------------------------------------------------

def test_round_trip_preserves_states(tmp_path):
    store = ChainStore(tmp_path / "chain.db")
    c = (Chain("f1", "title")
         .add(T("entry.a", "entry statement", "ran the parser"), Role.ENTRY)
         .add(U("sink.b", "sink statement"), Role.SINK))
    store.put_link(c.links[0].link)
    store.put_link(c.links[1].link)
    store.put_chain(c)

    back = store.chain("f1")
    assert back is not None
    assert [cl.link.state for cl in back.links] == [LinkState.MEASURED_TRUE, LinkState.UNMEASURED]
    assert back.links[0].link.evidence == "ran the parser"
    store.close()


def test_a_link_is_measured_once_and_reused(tmp_path):
    """The point of the rebuild: one measurement serves every chain that needs it."""
    store = ChainStore(tmp_path / "chain.db")
    shared = T("entry.shared", "a shared entry", "measured once")
    store.put_link(shared)
    for fid in ("f1", "f2", "f3"):
        store.put_link(shared)
        store.put_chain(Chain(fid, fid).add(shared, Role.ENTRY))
    assert len(store.conn.execute("SELECT * FROM links").fetchall()) == 1
    assert len(store.conn.execute("SELECT * FROM chain_links").fetchall()) == 3
    store.close()


def test_save_finding_refuses_a_vector_the_chain_cannot_support(tmp_path):
    store = ChainStore(tmp_path / "chain.db")
    c = (Chain("f1", "t")
         .add(U("entry.a", "unmeasured entry"), Role.ENTRY)
         .add(T("sink.b"), Role.SINK))
    for cl in c.links:
        store.put_link(cl.link)
    store.put_chain(c)

    accepted, why = store.save_finding(c, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert not accepted
    assert "entry.a" in why

    row = store.conn.execute("SELECT cvss_vector, refusals FROM findings WHERE finding_id='f1'").fetchone()
    assert row["cvss_vector"] == ""
    assert "entry.a" in row["refusals"]
    assert store.scorable_findings() == []
    store.close()


def test_save_finding_accepts_when_the_chain_is_complete(tmp_path):
    store = ChainStore(tmp_path / "chain.db")
    c = Chain("f1", "t").add(T("entry.a"), Role.ENTRY).add(T("sink.b"), Role.SINK)
    for cl in c.links:
        store.put_link(cl.link)
    store.put_chain(c)
    accepted, _ = store.save_finding(c, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert accepted
    assert store.scorable_findings() == ["f1"]
    store.close()


def test_next_measurements_prefers_the_link_that_unblocks_most(tmp_path):
    store = ChainStore(tmp_path / "chain.db")
    blocking = U("entry.blocks-three", "blocks three findings")
    lonely = U("entry.blocks-one", "blocks one finding")
    for key in ("entry.blocks-three", "entry.blocks-one"):
        pass
    store.put_link(blocking)
    store.put_link(lonely)
    for fid in ("f1", "f2", "f3"):
        store.put_chain(Chain(fid, fid).add(blocking, Role.ENTRY))
    store.put_chain(Chain("f4", "f4").add(lonely, Role.ENTRY))

    order = [k for k, _ in store.next_measurements()]
    assert order[0] == "entry.blocks-three"
    assert order[1] == "entry.blocks-one"
    store.close()


def test_a_chain_without_a_sink_is_not_scoreable():
    """Found in practice: entry and middle measured true, and the gate said True."""
    c = Chain("f", "t").add(T("entry.a"), Role.ENTRY).add(T("middle.b"), Role.MIDDLE)
    ok, why = c.scoreable()
    assert not ok
    assert "no sink link" in why


def test_a_chain_with_a_sink_and_no_gaps_is_scoreable():
    c = (Chain("f", "t")
         .add(T("entry.a"), Role.ENTRY)
         .add(T("middle.b"), Role.MIDDLE)
         .add(T("sink.c"), Role.SINK))
    assert c.scoreable() == (True, "")
