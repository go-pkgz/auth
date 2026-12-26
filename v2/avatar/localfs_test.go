package avatar

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAvatarStoreFS_Put(t *testing.T) {
	dir := t.TempDir()
	p := NewLocalFS(dir)

	avatar, err := p.Put("user1", nil)
	assert.Equal(t, "", avatar)
	assert.EqualError(t, err, "empty reader")

	avatar, err = p.Put("user1", strings.NewReader("some picture bin data"))
	require.Nil(t, err)
	assert.Equal(t, "b3daa77b4c04a9551b8781d03191fe098f325e67.image", avatar)
	fi, err := os.Stat(dir + "/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image")
	assert.NoError(t, err)
	assert.Equal(t, int64(21), fi.Size())

	avatar, err = p.Put("user2", strings.NewReader("some picture bin data 123"))
	require.Nil(t, err)
	assert.Equal(t, "a1881c06eec96db9901c7bbfe41c42a3f08e9cb4.image", avatar)
	fi, err = os.Stat(dir + "/84/a1881c06eec96db9901c7bbfe41c42a3f08e9cb4.image")
	assert.NoError(t, err)
	assert.Equal(t, int64(25), fi.Size())

	// with encoded id
	avatar, err = p.Put("f1881c06eec96db9901c7bbfe41c42a3f08e9cb8.image", strings.NewReader("some picture bin data 123"))
	require.Nil(t, err)
	assert.Equal(t, "f1881c06eec96db9901c7bbfe41c42a3f08e9cb8.image", avatar)
	fi, err = os.Stat(dir + "/56/f1881c06eec96db9901c7bbfe41c42a3f08e9cb8.image")
	assert.NoError(t, err)
	assert.Equal(t, int64(25), fi.Size())

	// with resize
	file, e := os.Open("testdata/circles.png")
	require.Nil(t, e)
	avatar, err = p.Put("user3", file)
	require.Nil(t, err)
	assert.Equal(t, "0b7f849446d3383546d15a480966084442cd2193.image", avatar)
	fi, err = os.Stat(dir + "/60/0b7f849446d3383546d15a480966084442cd2193.image")
	assert.NoError(t, err)
	assert.Equal(t, int64(11392), fi.Size())

	p = NewLocalFS("/dev/null")
	_, err = p.Put("user1", strings.NewReader("some picture bin data"))
	assert.EqualError(t, err, "failed to mkdir avatar location /dev/null/30: mkdir /dev/null: not a directory")
}

func TestAvatarStoreFS_PutKeepsPicture(t *testing.T) {
	dir := t.TempDir()
	p := NewLocalFS(dir)
	avatar, err := p.Put("user1", strings.NewReader("some picture bin data"))
	require.NoError(t, err)
	check := func(t *testing.T) {
		t.Helper()
		reader, _, err := p.Get(avatar)
		require.NoError(t, err)
		defer reader.Close()
		data, err := io.ReadAll(reader)
		require.NoError(t, err)
		assert.Equal(t, "some picture bin data", string(data))
	}

	t.Run("migrate to the same directory", func(t *testing.T) {
		n, err := Migrate(NewLocalFS(dir), p)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		check(t)
	})

	t.Run("failed reader", func(t *testing.T) {
		_, err := p.Put("user1", io.MultiReader(strings.NewReader("new"), iotest.ErrReader(errors.New("read failed"))))
		require.EqualError(t, err, "can't read avatar for user1: read failed")
		check(t)
	})
}

func TestAvatarStoreFS_Get(t *testing.T) {
	dir := t.TempDir()
	p := NewLocalFS(dir)
	err := os.MkdirAll(dir+"/30", 0o700)
	require.NoError(t, err)

	// file not exists
	r, size, err := p.Get("some_random_name.image")
	assert.Nil(t, r)
	assert.Equal(t, 0, size)
	assert.EqualError(t, err, "can't load avatar some_random_name.image, id: open "+dir+"/91/some_random_name.image: no such file or directory")
	// file exists
	err = os.WriteFile(dir+"/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image", []byte("something"), 0666) //nolint
	assert.NoError(t, err)
	r, size, err = p.Get("b3daa77b4c04a9551b8781d03191fe098f325e67.image")

	assert.NoError(t, err)
	assert.Equal(t, 9, size)
	data, err := io.ReadAll(r)
	assert.NoError(t, err)
	assert.Equal(t, "something", string(data))
}

func TestAvatarStoreFS_Location(t *testing.T) {
	p := NewLocalFS("/tmp/avatars.test")

	tbl := []struct {
		id  string
		res string
	}{
		{"abc", "/tmp/avatars.test/35"},
		{"xyz", "/tmp/avatars.test/69"},
		{"blah blah", "/tmp/avatars.test/29"},
		{"f1881c06eec96db9901c7bbfe41c42a3f08e9cb8", "/tmp/avatars.test/56"},
	}

	for i, tt := range tbl {
		assert.Equal(t, tt.res, p.location(tt.id), "test #%d", i)
	}
}

func TestAvatarStoreFS_ID(t *testing.T) {
	dir := t.TempDir()
	p := NewLocalFS(dir)
	err := os.MkdirAll(dir+"/30", 0o700)
	require.NoError(t, err)

	// file not exists
	id := p.ID("some_random_name.image")
	assert.Equal(t, "a008de0a2ccb3308b5d99ffff66436e15538f701", id) // "some_random_name.image"
	// file exists
	err = os.WriteFile(dir+"/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image", []byte("something"), 0666) //nolint
	require.NoError(t, err)
	touch := time.Date(2017, 7, 14, 2, 40, 0, 0, time.UTC) // 1500000000
	err = os.Chtimes(dir+"/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image", touch, touch)
	require.NoError(t, err)
	id = p.ID("b3daa77b4c04a9551b8781d03191fe098f325e67.image")
	assert.Equal(t, "325d5b451f32c2f8e7f30a9fd65bff6a42954d9a", id)
}

func TestAvatarStoreFS_Remove(t *testing.T) {
	dir := t.TempDir()
	p := NewLocalFS(dir)
	err := os.MkdirAll(dir+"/30", 0o700)
	require.NoError(t, err)

	rmErr := p.Remove("no-such-avatar")
	assert.ErrorIs(t, rmErr, ErrNotFound, "remove non-existing avatar")
	assert.ErrorIs(t, rmErr, os.ErrNotExist, "localfs keeps the underlying os.ErrNotExist in the chain")
	err = os.WriteFile(dir+"/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image", []byte("something"), 0666) //nolint
	require.NoError(t, err)

	assert.NoError(t, p.Remove("b3daa77b4c04a9551b8781d03191fe098f325e67.image"))
	_, err = os.Stat(dir + "/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image")
	assert.Error(t, err, "removed for real")
	t.Log(err)
}

func TestAvatarStoreFS_RemoveError(t *testing.T) {
	store := t.TempDir()
	p := NewLocalFS(store)

	// put a non-empty directory where Remove expects a file, so os.Remove fails with a real error
	// (not "not exist"); that error must be returned as-is, not masked as ErrNotFound
	const avatarID = "b3daa77b4c04a9551b8781d03191fe098f325e67.image" // hashes to partition 30
	avFile := store + "/30/" + avatarID
	require.NoError(t, os.MkdirAll(avFile, 0o700))
	require.NoError(t, os.WriteFile(avFile+"/child", []byte("x"), 0o600))

	err := p.Remove(avatarID)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound, "a genuine removal error must not be reported as ErrNotFound")
}

func TestAvatarStoreFS_List(t *testing.T) {
	dir := t.TempDir()
	p := NewLocalFS(dir)

	// write some avatars
	_, err := p.Put("user1", strings.NewReader("some picture bin data 1"))
	require.Nil(t, err)
	_, err = p.Put("user2", strings.NewReader("some picture bin data 2"))
	require.Nil(t, err)
	_, err = p.Put("user3", strings.NewReader("some picture bin data 3"))
	require.Nil(t, err)

	l, err := p.List()
	assert.NoError(t, err)
	assert.Equal(t, 3, len(l), "3 avatars listed")
	sort.Strings(l)
	assert.Equal(t, []string{"0b7f849446d3383546d15a480966084442cd2193.image", "a1881c06eec96db9901c7bbfe41c42a3f08e9cb4.image", "b3daa77b4c04a9551b8781d03191fe098f325e67.image"}, l)

	r, size, err := p.Get("0b7f849446d3383546d15a480966084442cd2193.image")
	assert.NoError(t, err)
	assert.Equal(t, 23, size)
	data, err := io.ReadAll(r)
	assert.NoError(t, err)
	assert.Equal(t, "some picture bin data 3", string(data))
}

func TestAvatarStoreFS_ListLinkedDirectory(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "avatars")
	require.NoError(t, os.Symlink(t.TempDir(), link))

	for _, storePath := range []string{link, link + "/../other"} {
		t.Run(strings.TrimPrefix(storePath, dir), func(t *testing.T) {
			src, dst := NewLocalFS(storePath), NewLocalFS(t.TempDir())
			avatar, err := src.Put("user1", strings.NewReader("some picture bin data"))
			require.NoError(t, err)

			n, err := Migrate(dst, src)
			require.NoError(t, err)
			assert.Equal(t, 1, n)

			l, err := dst.List()
			require.NoError(t, err)
			assert.Equal(t, []string{avatar}, l)
		})
	}
}

func TestAvatarStoreFS_ListFailed(t *testing.T) {
	for _, storePath := range []string{"", filepath.Join(t.TempDir(), "missing")} {
		_, err := NewLocalFS(storePath).List()
		require.ErrorIs(t, err, os.ErrNotExist, "path %q", storePath)
	}
}

func BenchmarkAvatarStoreFS_ID(b *testing.B) {
	dir := b.TempDir()
	p := NewLocalFS(dir)
	_ = os.MkdirAll(dir+"/30", 0o700)
	err := os.WriteFile(dir+"/30/b3daa77b4c04a9551b8781d03191fe098f325e67.image", []byte("something"), 0666) //nolint
	require.NoError(b, err)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.ID("b3daa77b4c04a9551b8781d03191fe098f325e67.image")
	}
}
