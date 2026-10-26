"""A copy is bounded when its length traces back to the allocation."""

from kataha.services import alloccopy

def test_the_mali_false_positive_is_not_reported():
    # The exact shape that sourceaudit flagged at line 372: the write offset is an
    # expression, the copied length is a constant.
    src = """
static unsigned int fw_core_dump_create_prstatus_note(char *name, struct elf_prstatus32 *prs)
{
        unsigned int note_name_sz;
        unsigned int note_sz;

        note_name_sz = strlen(name) + 1;
        note_sz = sizeof(struct elf32_note) + roundup(note_name_sz, 4) +
                  sizeof(struct elf_prstatus32);
        note = kmalloc(note_sz, GFP_KERNEL);
        if (!note)
                return 0;
        memcpy(note + 1, name, note_name_sz);
        memcpy((char *)(note + 1) + roundup(note_name_sz, 4), prs, sizeof(*prs));
        return note_sz;
}
"""
    assert alloccopy.check_source("core_dump.c", src) == []

def test_a_length_that_traces_to_the_allocation_is_fine():
    # The shape kernel code actually uses, and the one the line-adjacency rule
    # cannot see: length computed, stored, then copied.
    src = """
        len = nents * stride;
        if (len > limit)
                goto bad;
        buf = kmalloc(len, GFP_KERNEL);
        if (!buf)
                return -ENOMEM;
        memcpy(buf, src, len);
"""
    assert alloccopy.check_source("ok.c", src) == []

def test_a_length_unrelated_to_the_allocation_is_reported():
    src = """
        region = kmalloc(nents * sizeof(*region), GFP_KERNEL);
        if (!region)
                return -ENOMEM;
        memcpy(region, user, user_len);
"""
    found = alloccopy.check_source("bad.c", src)
    assert len(found) == 1
    assert found[0].buffer == "region"
    assert found[0].alloc_line < found[0].copy_line
    assert "do not reduce to the same expression" in found[0].reason

def test_a_copy_into_an_unknown_buffer_is_ignored():
    src = """
        memcpy(somewhere, user, user_len);
"""
    assert alloccopy.check_source("x.c", src) == []

def test_a_sizeof_copy_is_ignored():
    src = """
        out = kmalloc(count * sizeof(*out), GFP_KERNEL);
        memcpy(out, in, sizeof(*out));
"""
    assert alloccopy.check_source("x.c", src) == []

def test_a_resolved_name_matches_and_is_not_reported():
    # `n` is assigned the same expression the allocation used.
    src = """
        n = count * sizeof(*item);
        table = kmalloc(n, GFP_KERNEL);
        memcpy(table, src, n);
"""
    assert alloccopy.check_source("x.c", src) == []
