package vkteams

import (
	"encoding/json"
	"testing"
)

func TestParseTURN(t *testing.T) {
	var r map[string]json.RawMessage
	raw := `{"turn_server":{"username":"1893456000:u","credential":"pw","urls":["turn:1.2.3.4:3478?transport=udp","turn:1.2.3.4:3478","turns:5.6.7.8:443"]}}`
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}

	infos, err := parseTURN(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 2 || infos[0].Address != "1.2.3.4:3478" || infos[1].Address != "5.6.7.8:443" || infos[0].Password != "pw" {
		t.Fatalf("unexpected infos: %+v", infos)
	}
}

func TestResponseErrorEnvelopes(t *testing.T) {
	cases := map[string]bool{
		`{"status":{"code":20000}}`:                false,
		`{"response":{"statusCode":200}}`:          false,
		`{"response":{"statusCode":430}}`:          true,
		`{"error_code":102,"error_msg":"expired"}`: true,
	}
	for body, wantErr := range cases {
		var r map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatal(err)
		}
		if got := responseError("x", r) != nil; got != wantErr {
			t.Errorf("%s: error=%v, want %v", body, got, wantErr)
		}
	}
}
