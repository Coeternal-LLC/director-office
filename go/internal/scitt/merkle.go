package scitt

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/bits"
)

// The Merkle tree of RFC 9162 section 2.1, which RFC 9942 calls RFC9162_SHA256.

func LeafHash(entry []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(entry)
	return h.Sum(nil)
}

func node(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// split is the largest power of two below n (n > 1).
func split(n int) int { return 1 << (bits.Len(uint(n-1)) - 1) }

// Root is the tree's hash over leaf hashes.
func Root(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		h := sha256.Sum256(nil)
		return h[:]
	case 1:
		return leaves[0]
	}
	k := split(len(leaves))
	return node(Root(leaves[:k]), Root(leaves[k:]))
}

// InclusionPath proves that leaf i is in the tree.
func InclusionPath(leaves [][]byte, i int) [][]byte {
	if len(leaves) <= 1 {
		return nil
	}
	k := split(len(leaves))
	if i < k {
		return append(InclusionPath(leaves[:k], i), Root(leaves[k:]))
	}
	return append(InclusionPath(leaves[k:], i-k), Root(leaves[:k]))
}

// ConsistencyPath proves that the tree of the first m leaves is a prefix of this one.
func ConsistencyPath(leaves [][]byte, m int) [][]byte { return subproof(leaves, m, true) }

func subproof(leaves [][]byte, m int, whole bool) [][]byte {
	n := len(leaves)
	if m == n {
		if whole {
			return nil
		}
		return [][]byte{Root(leaves)}
	}
	k := split(n)
	if m <= k {
		return append(subproof(leaves[:k], m, whole), Root(leaves[k:]))
	}
	return append(subproof(leaves[k:], m-k, false), Root(leaves[:k]))
}

// RootFromInclusion recomputes the root from a leaf and its path (RFC 9162 section 2.1.3.2).
func RootFromInclusion(leaf []byte, index, size int, path [][]byte) ([]byte, error) {
	if index < 0 || index >= size {
		return nil, errors.New("inclusion: index outside the tree")
	}
	fn, sn, r := index, size-1, leaf
	for _, p := range path {
		if sn == 0 {
			return nil, errors.New("inclusion: path too long")
		}
		if fn&1 == 1 || fn == sn {
			r = node(p, r)
			for fn&1 == 0 && fn != 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			r = node(r, p)
		}
		fn, sn = fn>>1, sn>>1
	}
	if sn != 0 {
		return nil, errors.New("inclusion: path too short")
	}
	return r, nil
}

// VerifyConsistency checks that the log only grew between two roots (RFC 9162 section 2.1.4.2).
func VerifyConsistency(first, second int, root1, root2 []byte, path [][]byte) error {
	bad := errors.New("consistency: the later tree does not extend the earlier one")
	if first <= 0 || first > second {
		return errors.New("consistency: sizes out of order")
	}
	if first == second {
		if len(path) != 0 || !bytes.Equal(root1, root2) {
			return bad
		}
		return nil
	}
	if first&(first-1) == 0 {
		path = append([][]byte{root1}, path...)
	}
	if len(path) == 0 {
		return bad
	}
	fn, sn := first-1, second-1
	for fn&1 == 1 {
		fn, sn = fn>>1, sn>>1
	}
	fr, sr := path[0], path[0]
	for _, c := range path[1:] {
		if sn == 0 {
			return bad
		}
		if fn&1 == 1 || fn == sn {
			fr, sr = node(c, fr), node(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			sr = node(sr, c)
		}
		fn, sn = fn>>1, sn>>1
	}
	if sn != 0 || !bytes.Equal(fr, root1) || !bytes.Equal(sr, root2) {
		return bad
	}
	return nil
}
