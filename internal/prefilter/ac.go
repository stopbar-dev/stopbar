package prefilter

// Hit represents a matched anchor at byte offset Pos (start of anchor) in the input slice.
type Hit struct {
	PatternID int
	Pos       int
	Len       int
}

// Automaton is a zero-dependency, single-pass O(n) Aho-Corasick multi-pattern byte matcher.
// Dense 256-entry transition rows keep the hot scan loop to a single array index per byte.
type Automaton struct {
	next      [][256]int32
	outputs   [][]outputEntry
	caseFold  bool
	maxStates int
}

type outputEntry struct {
	id     int
	length int
}

type node struct {
	children map[byte]int32
	fail     int32
	outputs  []outputEntry
}

// Compile builds a deterministic Aho-Corasick automaton from (pattern, id) pairs.
// Duplicate patterns attach multiple IDs cleanly.
func Compile(patterns []string, ids []int, caseFold bool) *Automaton {
	nodes := []node{{children: make(map[byte]int32)}}

	for idx, pat := range patterns {
		if len(pat) == 0 {
			continue
		}
		cur := int32(0)
		for i := 0; i < len(pat); i++ {
			b := pat[i]
			if caseFold && b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			nxt, ok := nodes[cur].children[b]
			if !ok {
				nxt = int32(len(nodes))
				nodes[cur].children[b] = nxt
				nodes = append(nodes, node{children: make(map[byte]int32)})
			}
			cur = nxt
		}
		nodes[cur].outputs = append(nodes[cur].outputs, outputEntry{
			id:     ids[idx],
			length: len(pat),
		})
	}

	// BFS to compute failure links and compile dense transitions.
	nStates := len(nodes)
	next := make([][256]int32, nStates)
	outputs := make([][]outputEntry, nStates)

	queue := make([]int32, 0, nStates)
	for c := 0; c < 256; c++ {
		if nxt, ok := nodes[0].children[byte(c)]; ok {
			next[0][c] = nxt
			queue = append(queue, nxt)
		} else {
			next[0][c] = 0
		}
	}

	for head := 0; head < len(queue); head++ {
		u := queue[head]
		outputs[u] = append(outputs[u], nodes[u].outputs...)
		fail := nodes[u].fail
		if len(outputs[fail]) > 0 {
			outputs[u] = append(outputs[u], outputs[fail]...)
		}

		for c := 0; c < 256; c++ {
			if nxt, ok := nodes[u].children[byte(c)]; ok {
				next[u][c] = nxt
				nodes[nxt].fail = next[fail][c]
				queue = append(queue, nxt)
			} else {
				next[u][c] = next[fail][c]
			}
		}
	}

	return &Automaton{
		next:      next,
		outputs:   outputs,
		caseFold:  caseFold,
		maxStates: nStates,
	}
}

// FindAll scans data in a single O(n) pass and invokes fn for every anchor hit.
// Returning false from fn stops scanning early.
func (a *Automaton) FindAll(data []byte, fn func(Hit) bool) {
	if a == nil || len(data) == 0 || len(a.next) == 0 {
		return
	}
	next := a.next
	outputs := a.outputs
	fold := a.caseFold
	var state int32

	for i := 0; i < len(data); i++ {
		b := data[i]
		if fold && b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		state = next[state][b]
		if outs := outputs[state]; len(outs) > 0 {
			for _, o := range outs {
				if !fn(Hit{PatternID: o.id, Pos: i - o.length + 1, Len: o.length}) {
					return
				}
			}
		}
	}
}
