package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/agusibrahim/apksig-go/pkg/apksigblock"
)

var (
	ErrChannelMismatch     = errors.New("apktag: channel value mismatch")
	ErrChannelConflict     = errors.New("apktag: conflicting channel sources")
	ErrChannelModeMismatch = errors.New("apktag: incompatible channel mode")
)

// ChannelOptions describes one exact channel. Logger is local to this call.
type ChannelOptions struct {
	Channel  string
	BlockID  uint32
	Mode     Mode
	Replace  bool
	Logger   Logger
	ApkPath  string
	DestPath string
}

// ChannelResult identifies the selected representation. Reused means PrepareChannel copied the input unchanged.
type ChannelResult struct {
	Channel string
	BlockID uint32
	Mode    Mode
	Reused  bool
}

func (o ChannelOptions) known(id uint32) bool {
	return id == ChannelPairID || id == WallePairID || id == normalizeBlockID(o.BlockID)
}

// Inspect every relevant source independently. ReadChannelWithBlockID has a
// compatibility fallback to ZIP comments that would hide the actual source.
func channels(a *archive, o ChannelOptions) ([]ChannelResult, error) {
	var found []ChannelResult
	comment, ok, err := parseV1Comment(v1Comment(a))
	if err != nil {
		return nil, err
	}
	if ok {
		found = append(found, ChannelResult{Channel: comment, BlockID: ChannelPairID, Mode: ModeV1})
	}
	ids := []uint32{ChannelPairID, WallePairID}
	if id := normalizeBlockID(o.BlockID); !slices.Contains(ids, id) {
		ids = append(ids, id)
	}
	for _, id := range ids {
		value, ok, err := channelPair(a.block, id)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		channel := string(value)
		if id == WallePairID {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(value, &obj); err != nil {
				return nil, err
			}
			if err := json.Unmarshal(obj["channel"], &channel); err != nil {
				return nil, err
			}
		}
		found = append(found, ChannelResult{Channel: channel, BlockID: id, Mode: ModeV2})
	}
	return found, nil
}

// A non-nil archive means the input passed structural and signature
// checks. Only the channel selection may then need replacement.
func inspect(r io.ReaderAt, size int64, o ChannelOptions) (*archive, ChannelResult, error) {
	var want ChannelResult
	if err := ValidateBlockID(o.BlockID); err != nil {
		return nil, want, err
	}
	if _, err := validateChannel(o.Channel); err != nil {
		return nil, want, err
	}
	mode, err := normalizeMode(o.Mode)
	if err != nil {
		return nil, want, err
	}
	a, err := loadArchive(r, size)
	if err != nil {
		return nil, want, err
	}
	actual, err := selectedMode(a, ModeAuto)
	if err != nil {
		return nil, want, err
	}
	path := o.ApkPath
	if path == "" {
		path = readerPath(r)
	}
	LogPrintf(o.Logger, "checking channels in %s (mode %s)\n", path, actual)
	if err := verifyWithLog(a, actual, o.Logger); err != nil {
		return nil, want, err
	}
	id := normalizeBlockID(o.BlockID)
	if (mode != ModeAuto && mode != actual) || (id != ChannelPairID && actual == ModeV1) {
		return nil, want, fmt.Errorf("%w: requested %s block 0x%08x, APK requires %s", ErrChannelModeMismatch, mode, id, actual)
	}
	want = ChannelResult{Mode: actual, BlockID: id, Channel: o.Channel}
	found, err := channels(a, o)
	if err != nil {
		return nil, want, err
	}
	if len(found) == 0 {
		return a, want, ErrChannelNotFound
	}
	if len(found) > 1 {
		sources := make([]string, len(found))
		for i, c := range found {
			sources[i] = fmt.Sprintf("%s/0x%08x", c.Mode, c.BlockID)
		}
		return a, want, fmt.Errorf("%w: multiple sources %v", ErrChannelConflict, sources)
	}
	got := found[0]
	if got.Mode != actual || got.BlockID != id {
		return a, want, fmt.Errorf("%w: found %s/0x%08x, want %s/0x%08x", ErrChannelConflict, got.Mode, got.BlockID, actual, id)
	}
	if got.Channel != o.Channel {
		return a, want, fmt.Errorf("%w: %s/0x%08x got %q, want %q", ErrChannelMismatch, actual, id, got.Channel, o.Channel)
	}
	return a, want, nil
}

// VerifyChannel checks the signature and exact, unique channel without rewriting the input.
func VerifyChannel(r io.ReaderAt, size int64, o ChannelOptions) (ChannelResult, error) {
	_, result, err := inspect(r, size, o)
	if err != nil {
		return ChannelResult{}, err
	}
	return result, nil
}

// PrepareChannel verifies the base APK and writes an independent channel APK.
// VerifyChannel can check the persisted output after an external modification.
func PrepareChannel(r io.ReaderAt, size int64, w io.Writer, o ChannelOptions) (ChannelResult, error) {
	if w == nil {
		return ChannelResult{}, errors.New("apktag: nil Writer")
	}
	a, result, err := inspect(r, size, o)
	if a == nil {
		return ChannelResult{}, err
	}
	if err == nil && !o.Replace {
		result.Reused = true
		LogPrintf(o.Logger, "reusing channel in %s for %s\n", o.ApkPath, o.DestPath)
		return result, writeOutput(w, a.data)
	}
	if !o.Replace && !errors.Is(err, ErrChannelNotFound) {
		return ChannelResult{}, fmt.Errorf("%w: %w", ErrChannelExists, err)
	}
	if o.Replace {
		// Only change this private parsed view. Rebuild the Signing Block once,
		// preserving unknown pairs and the original offsets for rewriteBlockWithBytes.
		if a.block != nil {
			if result.Mode == ModeV1 && slices.ContainsFunc(a.block.Pairs, func(p apksigblock.Pair) bool { return o.known(p.ID) }) {
				return ChannelResult{}, ErrChannelModeMismatch
			}
			a.block.Pairs = slices.DeleteFunc(a.block.Pairs, func(p apksigblock.Pair) bool { return o.known(p.ID) })
		}
		if old, ok, _ := parseV1Comment(v1Comment(a)); ok {
			if result.Mode == ModeV2 {
				return ChannelResult{}, fmt.Errorf("%w: removing ZIP comment would invalidate modern signature", ErrChannelConflict)
			}
			// writeV1 sets the final EOCD comment length.
			a.data = a.data[:len(a.data)-len(old)-2-len(v1Marker)]
		}
	}
	var data []byte
	if result.Mode == ModeV1 {
		data, err = writeV1(a, o.Channel, o.Logger, o.ApkPath)
	} else {
		data, err = writeV2(a, o.Channel, result.BlockID, o.Logger, o.DestPath)
	}
	if err != nil {
		return ChannelResult{}, err
	}
	return result, writeOutput(w, data)
}
