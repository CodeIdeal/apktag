package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestChannelLifecycle(t *testing.T) {
	prepare := func(data []byte, o ChannelOptions) ([]byte, ChannelResult, error) {
		var out bytes.Buffer
		result, err := PrepareChannel(bytes.NewReader(data), int64(len(data)), &out, o)
		if err == nil {
			if _, e := VerifyChannel(bytes.NewReader(out.Bytes()), int64(out.Len()), o); e != nil {
				t.Fatal(e)
			}
		}
		return out.Bytes(), result, err
	}
	v1 := makeV1SignedAPK(t)
	modern := makeModernSignedAPK(t, true, true)
	for _, tc := range []struct {
		base []byte
		id   uint32
		mode Mode
	}{{v1, 0, ModeV1}, {modern, 0, ModeV2}, {modern, WallePairID, ModeV2}, {modern, 0x12345678, ModeV2}} {
		o := ChannelOptions{Channel: `{"chanel": "market"}`, BlockID: tc.id}
		data, res, err := prepare(tc.base, o)
		if err != nil || res.Mode != tc.mode || res.Reused {
			t.Fatalf("%+v %v", res, err)
		}
		same, res, err := prepare(data, o)
		if err != nil || !res.Reused || !bytes.Equal(same, data) {
			t.Fatalf("%+v %v", res, err)
		}
		o.Channel = "market"
		if _, _, err = prepare(data, o); !errors.Is(err, ErrChannelMismatch) {
			t.Fatal(err)
		}
		o.Replace = true
		if _, _, err = prepare(data, o); err != nil {
			t.Fatal(err)
		}
		o.Mode = ModeV1
		if tc.mode == ModeV1 {
			o.Mode = ModeV2
		}
		if _, _, err = prepare(data, o); !errors.Is(err, ErrChannelModeMismatch) {
			t.Fatal(err)
		}
	}
	o := ChannelOptions{Channel: "shop"}
	var dual bytes.Buffer
	data, _, err := prepare(modern, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := Pack(bytes.NewReader(data), int64(len(data)), "shop", &dual, TransformOptions{BlockID: WallePairID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = prepare(dual.Bytes(), o); !errors.Is(err, ErrChannelConflict) {
		t.Fatal(err)
	}
	o.Replace = true
	if _, _, err = prepare(dual.Bytes(), o); err != nil {
		t.Fatal(err)
	}
}
func TestModernWithSignedV1Comment(t *testing.T) {
	comment := binary.LittleEndian.AppendUint16([]byte("shop"), 4)
	data := signModern(t, makeZIP(t, string(comment)+V1Marker), false, false)
	for _, mode := range []Mode{ModeAuto, ModeV2} {
		for _, replace := range []bool{true, false} {
			_, err := PrepareChannel(bytes.NewReader(data), int64(len(data)), io.Discard, ChannelOptions{Channel: "shop", Mode: mode, Replace: replace})
			if !errors.Is(err, ErrChannelConflict) {
				t.Fatalf("%s %t: %v", mode, replace, err)
			}
		}
	}
}
