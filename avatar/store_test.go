package avatar

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAvatarStore_Migrate(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	// prep localfs
	plocal := NewLocalFS("/tmp/avatars.test")
	err := os.MkdirAll("/tmp/avatars.test", 0o700)
	require.NoError(t, err)
	defer os.RemoveAll("/tmp/avatars.test")

	// prep gridfs
	pgfs := prepGFStore(t)
	defer pgfs.Close()

	// write to localfs
	_, err = plocal.Put("user1", strings.NewReader("some picture bin data 1"))
	require.Nil(t, err)
	_, err = plocal.Put("user2", strings.NewReader("some picture bin data 2"))
	require.Nil(t, err)
	_, err = plocal.Put("user3", strings.NewReader("some picture bin data 3"))
	require.Nil(t, err)

	// migrate and check reported count
	count, err := Migrate(pgfs, plocal)
	require.NoError(t, err)
	assert.Equal(t, 3, count, "all 3 recs migrated")

	// list avatars
	l, err := pgfs.List()
	assert.NoError(t, err)
	assert.Equal(t, 3, len(l), "3 avatars listed in destination store")
	sort.Strings(l)
	assert.Equal(t, []string{"0b7f849446d3383546d15a480966084442cd2193.image", "a1881c06eec96db9901c7bbfe41c42a3f08e9cb4.image", "b3daa77b4c04a9551b8781d03191fe098f325e67.image"}, l)

	// try to read one of migrated avatars
	r, size, err := pgfs.Get("0b7f849446d3383546d15a480966084442cd2193.image")
	assert.NoError(t, err)
	assert.Equal(t, 23, size)
	data, err := io.ReadAll(r)
	assert.NoError(t, err)
	assert.Equal(t, "some picture bin data 3", string(data))
}

func TestStore_NewStore(t *testing.T) {
	tbl := []struct {
		name string
		uri  string
		res  string
		err  error
	}{
		{"local fs, default", "/tmp/ava_tmp", "localfs, path=/tmp/ava_tmp", nil},
		{"local fs, file: prefix", "file:///tmp/ava_tmp", "localfs, path=/tmp/ava_tmp", nil},
		{"bolt", "bolt:///tmp/ava_tmp", "boltdb, path=/tmp/ava_tmp", nil},
		{"valid mongo", "mongodb://127.0.0.1:27017/test?ava_db=db1&ava_coll=coll1", "mongo (grid fs), db=db1, bucket=coll1", nil},
		{"invalid mongo", "mongodb://127.0.0.1:1/test?ava_db=db1&ava_coll=coll1&serverSelectionTimeoutMS=200", "",
			fmt.Errorf("failed to connect to mongo server")},
		{"unknown store", "blah:///tmp/ava_tmp", "", fmt.Errorf(`can't parse store url, unsupported scheme "blah"`)},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			if strings.Contains(tt.uri, "mongodb://") && tt.err == nil {
				if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
					t.Skip("ENABLE_MONGO_TESTS env variable is not set")
				}
			}
			res, err := NewStore(tt.uri)
			if tt.err != nil {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.err.Error())
				return
			}
			require.NoError(t, err)
			defer res.Close()
			assert.Equal(t, tt.res, res.String())
		})
	}
}

func TestStore_NewStoreErrorsHideURI(t *testing.T) {
	// regression: parse errors echoed the store uri, password included
	tbl := []struct {
		name, uri, err, secret string
	}{
		{"mongo, bad escape in password", "mongodb://user:se%zzcret@127.0.0.1:27017/test", "can't parse mongo store uri", "%zz"},
		{"mongo, slash in password", "mongodb://user:longsecret/abc@127.0.0.1:27017/test", "can't parse mongo store uri", "longsecret"},
		{"unknown scheme with credentials", "redis://user:secret@127.0.0.1:6379/0", `can't parse store url, unsupported scheme "redis"`, "secret"},
		{"credentials before the scheme", "user:secret@mongodb://127.0.0.1:27017/test", "can't parse store url, unsupported scheme", "secret"},
		{"no scheme separator, later ://", "mongodb:user:secret@host/db?x=http://y", "can't parse store url, unsupported scheme", "secret"},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewStore(tt.uri)
			require.EqualError(t, err, tt.err)
			assert.NotContains(t, err.Error(), tt.secret)
		})
	}
}

func TestStore_NewStoreMongoPingFailureDisconnects(t *testing.T) {
	// regression: a failed ping left the mongo client and its monitor goroutines running
	before := runtime.NumGoroutine()
	_, err := NewStore("mongodb://127.0.0.1:1/test?serverSelectionTimeoutMS=200")
	require.Error(t, err)
	after := runtime.NumGoroutine()
	for deadline := time.Now().Add(3 * time.Second); after > before && time.Now().Before(deadline); after = runtime.NumGoroutine() {
		time.Sleep(50 * time.Millisecond)
	}
	assert.LessOrEqual(t, after, before)
}

func TestStore_parseExtMongoURI(t *testing.T) {
	tbl := []struct {
		name        string
		inp         string
		db, coll, u string
		err         error
	}{
		{"simple", "blah", "test", "avatars_fs", "blah", nil},
		{"both", "mongodb://user:password@127.0.0.1:27017/test?ssl=true&ava_db=db1&ava_coll=coll1", "db1", "coll1",
			"mongodb://user:password@127.0.0.1:27017/test?ssl=true", nil},
		{"default_both", "mongodb://user:password@127.0.0.1:27017/test?ssl=true&xyz=123", "test", "avatars_fs",
			"mongodb://user:password@127.0.0.1:27017/test?ssl=true&xyz=123", nil},
		{"default_db", "mongodb://user:password@127.0.0.1:27017/test?ssl=true&xyz=123&ava_coll=coll1", "test", "coll1",
			"mongodb://user:password@127.0.0.1:27017/test?ssl=true&xyz=123", nil},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			db, coll, u, err := parseExtMongoURI(tt.inp)
			if tt.err != nil {
				assert.EqualError(t, err, tt.err.Error())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.db, db)
			assert.Equal(t, tt.coll, coll)
			assert.Equal(t, tt.u, u)
		})
	}
}
