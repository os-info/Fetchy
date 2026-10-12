package manifest

import "testing"

func FuzzFromJSONValidate(f *testing.F) {
	f.Add([]byte(`{"id":"a","piece_size":262144,"files":[{"path":"../y","size":-1}]}`))
	f.Add([]byte(`{"id":"ok","piece_size":262144,"block_size":16384,"total_pieces":1,"total_size":1,"files":[{"path":"x","size":1,"piece_count":1}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			data = data[:1<<20]
		}
		m, err := FromJSON(data)
		if err == nil && m != nil {
			_ = m.Validate()
		}
	})
}
