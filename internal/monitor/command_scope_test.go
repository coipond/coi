package monitor

import (
	"reflect"
	"testing"
)

func TestSplitShellCommands(t *testing.T) {
	for _, tc := range []struct {
		code string
		want []string
	}{
		{"a; b && c || d | e & f", []string{"a", "b", "c", "d", "e", "f"}},
		{"a\nb", []string{"a", "b"}},
		{"x=$(a) `b` (c)", []string{"x=$", "a", "b", "c"}},
		{`grep 'a; b' "c | d" e\;f`, []string{`grep 'a; b' "c | d" e\;f`}},
		{`echo "a \" ; b"; c`, []string{`echo "a \" ; b"`, "c"}},
		{"echo 'open", []string{"echo 'open"}},
		{"cat <<EOF > f; a\nb; c\nEOF\nd", []string{"cat <<EOF > f", "a", "d"}},
		{"cat <<-'E O' x\n\tb\n\tE O\nc", []string{"cat <<-'E O' x", "c"}},
		{"cat <<\"A\" <<B\na\nA\nb\nB\nc", []string{`cat <<"A" <<B`, "c"}},
		{"cat <<\\E|a\nb\nE\nc", []string{`cat <<\E`, "a", "c"}},
		{"cat <<E\nb\nE\nc\nd", []string{"cat <<E", "c", "d"}},
		{"cat <<EOF\nb\nEOFX", []string{"cat <<EOF"}},
		{"cat <<<x; a", []string{"cat <<<x", "a"}},
		{"x=$((1<<2)); a\nb", []string{"x=$", "a", "b"}},
		{"a # b; c <<E\nd#e", []string{"a", "d#e"}},
	} {
		if got := splitShellCommands(tc.code); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitShellCommands(%q) = %q, want %q", tc.code, got, tc.want)
		}
	}
}

func TestNextShellWord(t *testing.T) {
	for _, tc := range []struct {
		s    string
		want []string
	}{
		{"  a\tb\nc ", []string{"a", "b", "c"}},
		{`'bash -i' x`, []string{"bash -i", "x"}},
		{`"a \"b\" \$c \d" e`, []string{`a "b" $c \d`, "e"}},
		{`a\ b c`, []string{"a b", "c"}},
		{`'b'ash"" -i`, []string{"bash", "-i"}},
		{`"open`, []string{"open"}},
		{`end\`, []string{"end"}},
	} {
		var got []string
		for pos := 0; ; {
			w, _, end, ok := nextShellWord(tc.s, pos)
			if !ok {
				break
			}
			got = append(got, w)
			pos = end
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("nextShellWord words of %q = %q, want %q", tc.s, got, tc.want)
		}
	}
}
