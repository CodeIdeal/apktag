package core

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/agusibrahim/apksig-go/pkg/apksigblock"
)

func TestBrokenV2WithValidV3(t *testing.T) {
	data := makeModernSignedAPK(t, true, false)
	a, err := loadArchive(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range a.block.Pairs {
		if p.ID == apksigblock.IDV2Signature {
			i := bytes.Index(data, p.Value)
			if i < 0 {
				t.Fatal("V2 pair missing")
			}
			data[i+len(p.Value)-1] ^= 1
		}
	}
	a, err = loadArchive(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifyArchive(a)
	if err != nil || !v.V3Verified || v.V2Verified {
		t.Fatalf("fixture: %v %v", v, err)
	}
	if err := RemoveChannel(bytes.NewReader(data), int64(len(data)), io.Discard, TransformOptions{VerifyInput: true}); !errors.Is(err, ErrUnverifiedInput) {
		t.Fatal(err)
	}
}
