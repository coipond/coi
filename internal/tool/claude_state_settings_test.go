package tool

import (
	"reflect"
	"testing"
)

func TestClaudeStateSettingsMarksAutocompactDialogSeen(t *testing.T) {
	c := NewClaude().(*ClaudeTool)

	got := c.StateSettings([]byte(`{
		"userID": "device-1",
		"oauthAccount": {"accountUuid": "acct-1"},
		"lowerAutoWindowAskedOf": ["other", "acct-1"]
	}`))

	want := map[string]interface{}{
		"lowerAutoWindowAskedOf": []interface{}{"other", "acct-1", "device-1"},
		"lowerAutoWindowToldTo":  []interface{}{"acct-1", "device-1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("StateSettings() = %#v, want %#v", got, want)
	}
}

func TestClaudeStateSettingsWithoutIDs(t *testing.T) {
	c := NewClaude().(*ClaudeTool)
	for _, in := range []string{``, `not json`, `{}`, `{"oauthAccount": {}}`} {
		if got := c.StateSettings([]byte(in)); got != nil {
			t.Errorf("StateSettings(%q) = %#v, want nil", in, got)
		}
	}
}
