import hashlib
import pytest
from certproof import merkle as m

def leaves(n):
    return [m.leaf_hash(b"cert-%d" % i) for i in range(n)]

@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 100, 1000])
def test_every_proof_verifies(n):
    ls = leaves(n)
    lv = m.build(ls)
    r = m.root(lv)
    for i in range(n):
        p = m.prove(lv, i)
        assert len(p) == m.proof_length(i, n)
        assert m.root_from_proof(ls[i], i, n, p) == r

def test_single_leaf_root_is_leaf_and_proof_empty():
    ls = leaves(1)
    lv = m.build(ls)
    assert m.root(lv) == ls[0] and m.prove(lv, 0) == []

def test_depth_for_10000():
    assert max(m.proof_length(i, 10000) for i in range(10000)) == 14

def test_wrong_leaf_index_count_or_proof_fail():
    n = 13
    ls = leaves(n); lv = m.build(ls); r = m.root(lv)
    p = m.prove(lv, 5)
    assert m.root_from_proof(ls[5], 5, n, p) == r
    assert m.root_from_proof(ls[5], 4, n, p) != r          # wrong index (same proof length)
    assert m.root_from_proof(ls[6], 5, n, p) != r          # wrong leaf
    with pytest.raises(ValueError): m.root_from_proof(ls[5], 5, n, p[:-1])       # truncated
    with pytest.raises(ValueError): m.root_from_proof(ls[5], 5, n, p + [p[0]])   # extended
    with pytest.raises(ValueError): m.root_from_proof(ls[5], 13, n, p)           # index >= count
    with pytest.raises(ValueError): m.root_from_proof(ls[5], 5, n, [p[0][:8]] + p[1:])
    q = list(p); q[0] = bytes([q[0][0] ^ 1]) + q[0][1:]
    assert m.root_from_proof(ls[5], 5, n, q) != r           # flipped proof bit

def test_no_duplication_second_tree_flaw():
    # With duplication, [a,b,c] and [a,b,c,c] share a root. With promotion they must not.
    a, b, c = leaves(3)
    assert m.root(m.build([a, b, c])) != m.root(m.build([a, b, c, c]))

def test_leaf_and_node_domains_differ():
    x, y = leaves(2)
    assert m.node_hash(x, y) != m.leaf_hash(x + y)
    # an interior node cannot be passed off as a leaf
    assert m.leaf_hash(x + y) != hashlib.sha256(b"\x01" + x + y).digest()[:16]

def test_empty_batch_rejected():
    with pytest.raises(ValueError): m.build([])
