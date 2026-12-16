package testing

// Byte examples in README.md for the signed resign and reshare messages. The README text is
// compared with renderings built from the independent encoder, the bytes are rebuilt from what the
// README says (hex lines, byte maps of fixture components) and compared with the generated code.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
)

// wireComponent is one consecutive piece of an encoding: literal bytes, or the SSZ of a fixture.
type wireComponent struct {
	name string
	ref  string
	b    []byte
}

func operatorRef(id uint64) string { return fmt.Sprintf("fixtures.GenerateOperators(13)[%d]", id-1) }

func proofRef(n, i int) string { return fmt.Sprintf("fixtures.TestOperator%dProof%dOperators", i+1, n) }

// fixedComponents splits the fixed part of a container encoding by its layout table.
func fixedComponents(container string, enc []byte) []wireComponent {
	out := []wireComponent{}
	for _, f := range wireLayouts[container] {
		name := container + "." + f.name
		if strings.HasSuffix(f.sszType, "offset") {
			name += " offset"
		}
		out = append(out, wireComponent{name: name, b: enc[f.start:f.end]})
	}
	return out
}

func listComponents(name string, items []wireComponent) []wireComponent {
	table := []byte{}
	offset := 4 * len(items)
	for _, it := range items {
		table = append(table, le32(uint32(offset))...)
		offset += len(it.b)
	}
	return append([]wireComponent{{name: name + " offsets", b: table}}, items...)
}

func operatorComponents(ops []*spec.Operator) []wireComponent {
	out := []wireComponent{}
	for _, op := range ops {
		out = append(out, wireComponent{name: fmt.Sprintf("Operator %d", op.ID), ref: operatorRef(op.ID), b: encOperator(op)})
	}
	return out
}

func proofComponents(proofs []*spec.SignedProof) []wireComponent {
	n := len(proofs)
	out := []wireComponent{}
	for i, p := range proofs {
		out = append(out, wireComponent{name: fmt.Sprintf("SignedProof of operator %d", i+1), ref: proofRef(n, i), b: encSignedProof(p)})
	}
	return out
}

func concatComponents(cs []wireComponent) []byte {
	out := []byte{}
	for _, c := range cs {
		out = append(out, c.b...)
	}
	return out
}

func offsetsComponent(name string, fixed int, parts ...[]wireComponent) wireComponent {
	b := []byte{}
	offset := fixed
	for _, p := range parts {
		b = append(b, le32(uint32(offset))...)
		offset += len(concatComponents(p))
	}
	return wireComponent{name: name, b: b}
}

// resignMessageComponents splits a ResignMessage into components; inner is the index range of
// the Resign container.
func resignMessageComponents(m exampleResignMsg, d *wireDomain) (cs []wireComponent, innerFirst, innerLast int) {
	resignEnc := encResign(m.resign, d)
	ops := listComponents("Operators", operatorComponents(m.operators))
	resign := append(fixedComponents("Resign", resignEnc), wireComponent{name: "Resign.WithdrawalCredentials", b: m.resign.WithdrawalCredentials})
	proofs := listComponents("Proofs", proofComponents(m.proofs))
	cs = append([]wireComponent{offsetsComponent("ResignMessage offsets (Operators, Resign, Proofs)", 12, ops, resign, proofs)}, ops...)
	innerFirst = len(cs)
	cs = append(cs, resign...)
	innerLast = len(cs) - 1
	cs = append(cs, proofs...)
	return cs, innerFirst, innerLast
}

func reshareMessageComponents(m exampleReshareMsg, d *wireDomain) (cs []wireComponent, innerFirst, innerLast int) {
	reshareEnc := encReshare(m.reshare, d)
	reshare := fixedComponents("Reshare", reshareEnc)
	reshare = append(reshare, listComponents("Reshare.OldOperators", operatorComponents(m.reshare.OldOperators))...)
	reshare = append(reshare, listComponents("Reshare.NewOperators", operatorComponents(m.reshare.NewOperators))...)
	reshare = append(reshare, wireComponent{name: "Reshare.WithdrawalCredentials", b: m.reshare.WithdrawalCredentials})
	proofs := listComponents("Proofs", proofComponents(m.proofs))
	cs = []wireComponent{offsetsComponent("ReshareMessage offsets (Reshare, Proofs)", 8, reshare, proofs)}
	innerFirst = len(cs)
	cs = append(cs, reshare...)
	innerLast = len(cs) - 1
	cs = append(cs, proofs...)
	return cs, innerFirst, innerLast
}

// exampleMessageComponents returns the components of message i of an example on Hoodi.
func exampleMessageComponents(e ownerHashExample, i int) (cs []wireComponent, inner string, innerFirst, innerLast int) {
	if len(e.resigns) > 0 {
		cs, innerFirst, innerLast = resignMessageComponents(e.resigns[i], &wireHoodiDomain)
		return cs, "Resign", innerFirst, innerLast
	}
	cs, innerFirst, innerLast = reshareMessageComponents(e.reshares[i], &wireHoodiDomain)
	return cs, "Reshare", innerFirst, innerLast
}

func messageTypeName(e ownerHashExample) string {
	if len(e.resigns) > 0 {
		return "ResignMessage"
	}
	return "ReshareMessage"
}

func byteSpan(cs []wireComponent, first, last int) (int, int) {
	start := len(concatComponents(cs[:first]))
	return start, start + len(concatComponents(cs[first:last+1]))
}

// ---- README renderings ----

func renderSingleExample(e ownerHashExample) string {
	cs, inner, first, last := exampleMessageComponents(e, 0)
	all := concatComponents(cs)
	var sb strings.Builder
	fmt.Fprintf(&sb, "<!-- message bytes: %s -->\n", e.name)
	fmt.Fprintf(&sb, "<details>\n<summary><code>%s</code>: one <code>%s</code>, %d bytes, SHA-256 <code>%s</code></summary>\n\n", e.name, messageTypeName(e), len(all), sha256Hex(all))
	innerStart, innerEnd := byteSpan(cs, first, last)
	fmt.Fprintf(&sb, "Lines %d–%d are the `%s` container, bytes %d–%d of the message.\n\n", first+1, last+1, inner, innerStart, innerEnd)
	sb.WriteString("| Line | Start | End | Component | Fixture |\n|---|---|---|---|---|\n")
	pos := 0
	for i, c := range cs {
		ref := "—"
		if c.ref != "" {
			ref = "`" + c.ref + "`"
		}
		fmt.Fprintf(&sb, "| %d | %d | %d | %s | %s |\n", i+1, pos, pos+len(c.b), c.name, ref)
		pos += len(c.b)
	}
	sb.WriteString("\n```\n")
	for _, c := range cs {
		sb.WriteString(hex.EncodeToString(c.b) + "\n")
	}
	sb.WriteString("```\n\n</details>\n")
	return sb.String()
}

// nonceSpan is the position of the inner Nonce field in message i of an example.
func nonceSpan(e ownerHashExample, i int) (int, int, []byte) {
	cs, inner, _, _ := exampleMessageComponents(e, i)
	pos := 0
	for _, c := range cs {
		if c.name == inner+".Nonce" {
			return pos, pos + len(c.b), c.b
		}
		pos += len(c.b)
	}
	panic("no nonce")
}

func renderBulkExample(e ownerHashExample, single ownerHashExample) string {
	start, end, nonce := nonceSpan(e, 0)
	m0 := concatComponents(firstOf(exampleMessageComponents(e, 0)))
	cs1, inner, _, _ := exampleMessageComponents(e, 1)
	m1 := concatComponents(cs1)
	all := append(append([]byte{}, m0...), m1...)
	var sb strings.Builder
	fmt.Fprintf(&sb, "<!-- bulk bytes: %s -->\n", e.name)
	fmt.Fprintf(&sb, "Message 0 of `%s` is the `%s` message with bytes %d–%d (`%s.Nonce`) set to `%s`.\n\n", e.name, single.name, start, end, inner, hex.EncodeToString(nonce))
	sb.WriteString("| Part | Bytes | SHA-256 |\n|---|---|---|\n")
	fmt.Fprintf(&sb, "| message 0 | %d | `%s` |\n", len(m0), sha256Hex(m0))
	fmt.Fprintf(&sb, "| message 1 | %d | `%s` |\n", len(m1), sha256Hex(m1))
	fmt.Fprintf(&sb, "| concatenation | %d | `%s` |\n\n", len(all), sha256Hex(all))
	fmt.Fprintf(&sb, "Message 1, piece by piece. A fixture row is the SSZ encoding of that value in `testing/fixtures`.\n\n")
	fmt.Fprintf(&sb, "<!-- byte map: %s message 1 -->\n", e.name)
	sb.WriteString("| Start | End | Component | Bytes |\n|---|---|---|---|\n")
	pos := 0
	for _, c := range cs1 {
		val := "`" + hex.EncodeToString(c.b) + "`"
		if c.ref != "" {
			val = "SSZ of `" + c.ref + "`"
		}
		fmt.Fprintf(&sb, "| %d | %d | %s | %s |\n", pos, pos+len(c.b), c.name, val)
		pos += len(c.b)
	}
	return sb.String()
}

func firstOf(cs []wireComponent, _ string, _, _ int) []wireComponent { return cs }

// ---- README parsing ----

func readReadme(t *testing.T) string {
	raw, err := os.ReadFile("../README.md")
	require.NoError(t, err)
	return string(raw)
}

// readmeAfter returns the README text after a marker line.
func readmeAfter(t *testing.T, readme, marker string) string {
	i := strings.Index(readme, marker)
	require.GreaterOrEqual(t, i, 0, "README has %q", marker)
	return readme[i+len(marker):]
}

// readmeHexLines returns the lines of the first fenced block after the marker.
func readmeHexLines(t *testing.T, readme, marker string) [][]byte {
	rest := readmeAfter(t, readme, marker)
	open := strings.Index(rest, "```\n")
	require.GreaterOrEqual(t, open, 0)
	rest = rest[open+4:]
	end := strings.Index(rest, "```")
	require.GreaterOrEqual(t, end, 0)
	out := [][]byte{}
	for _, l := range strings.Split(strings.TrimSpace(rest[:end]), "\n") {
		b, err := hex.DecodeString(strings.TrimSpace(l))
		require.NoError(t, err, "README hex line")
		out = append(out, b)
	}
	return out
}

// fixtureSSZ resolves the fixture names a byte map may use to their generated SSZ encodings.
func fixtureSSZ(t *testing.T) map[string][]byte {
	out := map[string][]byte{}
	for i, op := range committeeOperators(13) {
		b, err := op.MarshalSSZ()
		require.NoError(t, err)
		out[operatorRef(uint64(i+1))] = b
	}
	for _, n := range []int{4, 7, 10, 13} {
		for i, p := range committeeProofs(n) {
			b, err := p.MarshalSSZ()
			require.NoError(t, err)
			out[proofRef(n, i)] = b
		}
	}
	return out
}

// rebuildFromByteMap reads the byte map table after the marker and concatenates its rows,
// resolving fixture rows to their SSZ encoding.
func rebuildFromByteMap(t *testing.T, readme, marker string) []byte {
	rest := readmeAfter(t, readme, marker)
	refs := fixtureSSZ(t)
	lines := strings.Split(rest, "\n")
	out := []byte{}
	rows := 0
	for _, l := range lines[1:] {
		if !strings.HasPrefix(l, "|") {
			if rows > 0 {
				break
			}
			continue
		}
		cells := strings.Split(strings.Trim(l, "|"), "|")
		require.Len(t, cells, 4, l)
		startCell := strings.TrimSpace(cells[0])
		if startCell == "Start" || strings.HasPrefix(startCell, "---") {
			continue
		}
		start, err := strconv.Atoi(startCell)
		require.NoError(t, err)
		end, err := strconv.Atoi(strings.TrimSpace(cells[1]))
		require.NoError(t, err)
		require.Equal(t, len(out), start, "row starts where the previous one ended: %s", l)
		val := strings.TrimSpace(cells[3])
		var b []byte
		if strings.HasPrefix(val, "SSZ of `") {
			name := strings.TrimSuffix(strings.TrimPrefix(val, "SSZ of `"), "`")
			var ok bool
			b, ok = refs[name]
			require.True(t, ok, "known fixture %s", name)
		} else {
			b, err = hex.DecodeString(strings.Trim(val, "`"))
			require.NoError(t, err)
		}
		require.Equal(t, end-start, len(b), l)
		out = append(out, b...)
		rows++
	}
	require.Greater(t, rows, 0)
	return out
}

func TestWireReadmeMessageBytes(t *testing.T) {
	readme := readReadme(t)
	singles := map[string]string{"resign_bulk": "resign_single", "reshare_bulk": "reshare_single"}
	for _, name := range []string{"resign_single", "reshare_single"} {
		t.Run(name, func(t *testing.T) {
			e := exampleByName(t, name)
			cs, inner, first, last := exampleMessageComponents(e, 0)
			want := concatComponents(cs)
			require.Equal(t, e.handBytes(&wireHoodiDomain)[0], want, "components cover the hand encoding")
			generated := marshalAll(t, e.specMessages(sameDomain(wireHoodiDomain, 1)))[0]
			require.Equal(t, hex.EncodeToString(generated), hex.EncodeToString(want))
			require.True(t, strings.Contains(readme, renderSingleExample(e)), "README carries the %s message bytes", name)

			// Rebuild from the README lines alone.
			lines := readmeHexLines(t, readme, fmt.Sprintf("<!-- message bytes: %s -->", name))
			require.Len(t, lines, len(cs))
			require.Equal(t, hex.EncodeToString(generated), hex.EncodeToString(bytes.Join(lines, nil)))
			require.Equal(t, ownerHashGoldens[name].printed, ownerHashHex([][]byte{bytes.Join(lines, nil)}))

			// The inner container lines are the generated Resign or Reshare encoding.
			msgs := e.specMessages(sameDomain(wireHoodiDomain, 1))
			var innerEnc []byte
			var err error
			if inner == "Resign" {
				innerEnc, err = msgs[0].(*spec.ResignMessage).Resign.MarshalSSZ()
			} else {
				innerEnc, err = msgs[0].(*spec.ReshareMessage).Reshare.MarshalSSZ()
			}
			require.NoError(t, err)
			require.Equal(t, hex.EncodeToString(innerEnc), hex.EncodeToString(bytes.Join(lines[first:last+1], nil)))
		})
	}
	for _, name := range []string{"resign_bulk", "reshare_bulk"} {
		t.Run(name, func(t *testing.T) {
			e := exampleByName(t, name)
			single := exampleByName(t, singles[name])
			require.True(t, strings.Contains(readme, renderBulkExample(e, single)), "README carries the %s bulk bytes", name)
			generated := marshalAll(t, e.specMessages(sameDomain(wireHoodiDomain, 2)))

			// Message 0: the single example's README bytes with the stated nonce bytes.
			start, end, nonce := nonceSpan(e, 0)
			m0 := bytes.Join(readmeHexLines(t, readme, fmt.Sprintf("<!-- message bytes: %s -->", single.name)), nil)
			copy(m0[start:end], nonce)
			require.Equal(t, hex.EncodeToString(generated[0]), hex.EncodeToString(m0))

			// Message 1: rebuilt from the README byte map.
			m1 := rebuildFromByteMap(t, readme, fmt.Sprintf("<!-- byte map: %s message 1 -->", name))
			require.Equal(t, sha256Hex(generated[1]), sha256Hex(m1))
			require.Equal(t, hex.EncodeToString(e.handBytes(&wireHoodiDomain)[1]), hex.EncodeToString(m1))

			all := append(append([]byte{}, m0...), m1...)
			require.Equal(t, ownerHashGoldens[name].printed, ownerHashHex([][]byte{all}))
			bulk, err := spec.GetBulkMessageHash(e.specMessages(sameDomain(wireHoodiDomain, 2)))
			require.NoError(t, err)
			require.Equal(t, ownerHashGoldens[name].printed, hex.EncodeToString(bulk[:]))
		})
	}
	t.Run("hash_rows", func(t *testing.T) {
		for _, e := range ownerHashExamples() {
			g := ownerHashGoldens[e.name]
			row := fmt.Sprintf("| `%s` | %s | `%s` | `%s` |", e.name, exampleDescription[e.name], g.printed, g.digest)
			require.True(t, strings.Contains(readme, row), "README hash row %s", row)
		}
	})
}

// exampleDescription is the Messages column of the README hash table.
var exampleDescription = map[string]string{
	"resign_single":  "4-operator validator, operators 1–4, nonce 1",
	"resign_bulk":    "4-operator validator, operators 1–4, nonce 65535; 7-operator validator, operators 1–7, nonce 65536",
	"reshare_single": "4-operator validator, operators 1–4 to 5–8, thresholds 3 and 3, nonce 1",
	"reshare_bulk":   "4-operator validator, operators 1–4 to 5–8, thresholds 3 and 3, nonce 65535; 7-operator validator, operators 1–7 to 7–13, thresholds 5 and 5, nonce 65536",
}
