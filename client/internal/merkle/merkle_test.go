package merkle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

type vectors struct {
	LeafData   []string          `json:"leaf_data"`
	LeafHashes []string          `json:"leaf_hashes"`
	Roots      map[string]string `json:"roots"`
	Inclusion  []struct {
		Index, Size uint64
		Path        []string
	}
	Consistency []struct {
		First, Second uint64
		Proof         []string
	}
}

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hs(t *testing.T, ss []string) [][]byte {
	out := [][]byte{}
	for _, s := range ss {
		out = append(out, h(t, s))
	}
	return out
}

func load(t *testing.T) vectors {
	raw, err := os.ReadFile("../../../conformance/merkle.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestConformance(t *testing.T) {
	v := load(t)
	leaves := [][]byte{}
	for i, d := range v.LeafData {
		leaf := LeafHash(h(t, d))
		if hex.EncodeToString(leaf) != v.LeafHashes[i] {
			t.Fatalf("leaf %d", i)
		}
		leaves = append(leaves, leaf)
	}
	root := func(n uint64) []byte { return h(t, v.Roots[strconv.FormatUint(n, 10)]) }
	for n := range v.Roots {
		size, _ := strconv.Atoi(n)
		if !bytes.Equal(Root(leaves[:size]), h(t, v.Roots[n])) {
			t.Errorf("root %s", n)
		}
	}
	for _, c := range v.Inclusion {
		path := hs(t, c.Path)
		if !VerifyInclusion(c.Index, c.Size, leaves[c.Index], path, root(c.Size)) {
			t.Errorf("inclusion %d/%d", c.Index, c.Size)
		}
		if VerifyInclusion(c.Index, c.Size, leaves[(c.Index+1)%uint64(len(leaves))], path, root(c.Size)) {
			t.Errorf("inclusion %d/%d with the wrong leaf", c.Index, c.Size)
		}
		if VerifyInclusion(c.Index, c.Size, leaves[c.Index], append(path, leaves[0]), root(c.Size)) {
			t.Errorf("inclusion %d/%d with an extra hash", c.Index, c.Size)
		}
	}
	if VerifyInclusion(3, 3, leaves[0], nil, root(3)) {
		t.Error("index past the tree")
	}
	for _, c := range v.Consistency {
		proof := hs(t, c.Proof)
		if !VerifyConsistency(c.First, c.Second, root(c.First), root(c.Second), proof) {
			t.Errorf("consistency %d..%d", c.First, c.Second)
		}
		if c.First < c.Second && VerifyConsistency(c.First, c.Second, root(c.First), leaves[0], proof) {
			t.Errorf("consistency %d..%d to the wrong root", c.First, c.Second)
		}
		if c.First < c.Second && VerifyConsistency(c.First, c.Second, root(c.First), root(c.Second), append(proof, leaves[0])) {
			t.Errorf("consistency %d..%d with an extra hash", c.First, c.Second)
		}
	}
	for _, bad := range []struct{ a, b uint64 }{{0, 1}, {3, 2}} {
		if VerifyConsistency(bad.a, bad.b, leaves[0], leaves[0], nil) {
			t.Errorf("consistency %d..%d", bad.a, bad.b)
		}
	}
	if VerifyConsistency(2, 3, root(2), root(3), nil) {
		t.Error("empty consistency proof")
	}
	if VerifyConsistency(2, 2, root(2), root(2), [][]byte{leaves[0]}) {
		t.Error("equal sizes with a proof")
	}
}
