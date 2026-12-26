package avatar

import (
	"context"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/event"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/gridfs"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func TestGridFS_PutAndGet(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()
	avatar, err := p.Put("user1", strings.NewReader("some picture bin data"))
	require.Nil(t, err)
	assert.Equal(t, "b3daa77b4c04a9551b8781d03191fe098f325e67.image", avatar)

	rd, size, err := p.Get(avatar)
	require.Nil(t, err)
	assert.Equal(t, 21, size)
	data, err := io.ReadAll(rd)
	require.Nil(t, err)
	assert.Equal(t, "some picture bin data", string(data))

	_, _, err = p.Get("bad avatar")
	require.ErrorIs(t, err, gridfs.ErrFileNotFound)
	assert.EqualError(t, err, "can't read avatar bad avatar: file with given parameters not found")
	assert.Equal(t, "fddae9ce556712a6ece0e8951a6e7a05c51ed6bf", p.ID(avatar))
	assert.Equal(t, "70c881d4a26984ddce795f6f71817c9cf4480e79", p.ID("aaaa"), "no data, encode avatar id")

	l, err := p.List()
	require.Nil(t, err)
	assert.Equal(t, 1, len(l))
	assert.Equal(t, "b3daa77b4c04a9551b8781d03191fe098f325e67.image", l[0])
}

func TestGridFS_Remove(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()
	assert.ErrorIs(t, p.Remove("no-such-thing.image"), ErrNotFound)
	avatar, err := p.Put("user1", strings.NewReader("some picture bin data"))
	require.Nil(t, err)
	assert.Equal(t, "b3daa77b4c04a9551b8781d03191fe098f325e67.image", avatar)
	assert.NoError(t, p.Remove("b3daa77b4c04a9551b8781d03191fe098f325e67.image"), "remove real one")
	assert.ErrorIs(t, p.Remove("b3daa77b4c04a9551b8781d03191fe098f325e67.image"), ErrNotFound, "already removed")
}

// TestGridFS_PutKeepsSingleRevision proves repeated Put calls for the same user leave one
// stored file, that reads and ids come from the newest bytes, and that Remove takes the
// whole file with it.
func TestGridFS_PutKeepsSingleRevision(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()

	avatar, err := p.Put("user1", strings.NewReader("first picture"))
	require.NoError(t, err)
	firstID := p.ID(avatar)

	repeated, err := p.Put("user1", strings.NewReader("second picture bin data"))
	require.NoError(t, err)
	require.Equal(t, avatar, repeated)

	l, err := p.List()
	require.NoError(t, err)
	assert.Equal(t, []string{avatar}, l, "old revision dropped")

	rd, size, err := p.Get(avatar)
	require.NoError(t, err)
	defer rd.Close()
	data, err := io.ReadAll(rd)
	require.NoError(t, err)
	assert.Equal(t, "second picture bin data", string(data))
	assert.Equal(t, len("second picture bin data"), size)
	assert.NotEqual(t, firstID, p.ID(avatar), "id follows the newest bytes")

	require.NoError(t, p.Remove(avatar))
	_, _, err = p.Get(avatar)
	assert.Error(t, err, "nothing left to read")
}

// TestGridFS_RemoveAllRevisions covers avatars stored before revision cleanup: several
// gridfs files share the name, and removing the avatar has to take all of them.
func TestGridFS_RemoveAllRevisions(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()

	avatar, err := p.Put("user1", strings.NewReader("current picture"))
	require.NoError(t, err)

	bucket, err := gridfs.NewBucket(p.db, &options.BucketOptions{Name: &p.bucketName})
	require.NoError(t, err)
	_, err = bucket.UploadFromStream(avatar, strings.NewReader("stale revision"),
		&options.UploadOptions{Metadata: bson.M{"hash": "stale"}})
	require.NoError(t, err)

	ids, err := p.revisionIDs(bucket, avatar)
	require.NoError(t, err)
	require.Len(t, ids, 2, "two revisions to start with")

	require.NoError(t, p.Remove(avatar))
	ids, err = p.revisionIDs(bucket, avatar)
	require.NoError(t, err)
	assert.Empty(t, ids, "every revision removed")
	_, _, err = p.Get(avatar)
	assert.Error(t, err)
}

func TestGridFS_List(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()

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

func TestGridFS_ListIncomplete(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()

	files := make([]any, 200) // more than the first response of the server has, 101
	for i := range files {
		files[i] = bson.M{"filename": strconv.Itoa(i) + ".image"}
	}
	_, err := p.db.Collection("ava_fs.files").InsertMany(context.Background(), files)
	require.NoError(t, err)

	l, err := p.List()
	require.NoError(t, err)
	assert.Len(t, l, 200)

	monitored := prepMonitoredGFStore(t, &event.CommandMonitor{Succeeded: func(_ context.Context, e *event.CommandSucceededEvent) {
		if e.CommandName == "find" {
			cursors := bson.A{e.Reply.Lookup("cursor", "id").Int64()}
			kill := bson.D{{Key: "killCursors", Value: "ava_fs.files"}, {Key: "cursors", Value: cursors}}
			assert.NoError(t, p.db.RunCommand(context.Background(), kill).Err())
		}
	}})
	_, err = monitored.List()
	require.ErrorContains(t, err, "CursorNotFound")
}

// TestGridFS_PutConcurrent proves overlapping Put calls for the same user leave the avatar
// readable. Each call deletes only the revisions older than its own upload, so neither can
// remove what the other just wrote.
func TestGridFS_PutConcurrent(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()

	for range 5 {
		var wg sync.WaitGroup
		for _, data := range []string{"first picture data", "second picture data"} {
			wg.Add(1)
			go func(data string) {
				defer wg.Done()
				_, e := p.Put("user1", strings.NewReader(data))
				assert.NoError(t, e)
			}(data)
		}
		wg.Wait()

		avatar := encodeID("user1") + imgSfx
		rd, size, err := p.Get(avatar)
		require.NoError(t, err, "avatar readable after concurrent puts")
		data, err := io.ReadAll(rd)
		require.NoError(t, err)
		require.NoError(t, rd.Close())
		assert.Positive(t, size)
		assert.Contains(t, []string{"first picture data", "second picture data"}, string(data))

		require.NoError(t, p.Remove(avatar))
	}
}

// TestGridFS_RemoveOlderRevisions checks the cleanup boundary directly: revisions uploaded
// before the kept one go, the kept one and anything newer stay.
func TestGridFS_RemoveOlderRevisions(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()

	bucket, err := gridfs.NewBucket(p.db, &options.BucketOptions{Name: &p.bucketName})
	require.NoError(t, err)

	const name = "concurrent.image"
	// the oldest upload has the largest ID, the other two share an upload date
	oldest, middle, newest := primitive.ObjectID{3}, primitive.ObjectID{1}, primitive.ObjectID{2}
	for _, rev := range []struct {
		id   primitive.ObjectID
		data string
		date time.Time
	}{
		{oldest, "oldest", time.Unix(1, 0)},
		{middle, "middle", time.Unix(2, 0)},
		{newest, "newest", time.Unix(2, 0)},
	} {
		err = bucket.UploadFromStreamWithID(rev.id, name, strings.NewReader(rev.data),
			&options.UploadOptions{Metadata: bson.M{"hash": rev.data}})
		require.NoError(t, err)
		update := bson.M{"$set": bson.M{"uploadDate": rev.date}}
		res, e := bucket.GetFilesCollection().UpdateOne(t.Context(), bson.M{"_id": rev.id}, update)
		require.NoError(t, e)
		require.Equal(t, int64(1), res.MatchedCount)
	}

	assert.Equal(t, "newest", p.ID(name))
	require.NoError(t, p.removeOlderRevisions(bucket, name, primitive.NilObjectID))
	ids, err := p.revisionIDs(bucket, name)
	require.NoError(t, err)
	require.Equal(t, []primitive.ObjectID{newest, middle, oldest}, ids, "nothing removed when the kept revision is missing")

	require.NoError(t, p.removeOlderRevisions(bucket, name, middle))
	left, err := p.revisionIDs(bucket, name)
	require.NoError(t, err)
	assert.Equal(t, []primitive.ObjectID{newest, middle}, left, "only the revision older than the kept one removed")
}

func TestGridFS_ReadTimeoutCoversServerSelection(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())

	client, err := mongo.Connect(t.Context(), options.Client().ApplyURI("mongodb://"+addr).SetServerSelectionTimeout(3*time.Second))
	require.NoError(t, err)
	p := NewGridFS(client, "test", "ava_fs", 50*time.Millisecond)
	defer p.Close()

	quickly := func(read func()) {
		t.Helper()
		start := time.Now()
		read()
		assert.Less(t, time.Since(start), 2*time.Second)
	}
	quickly(func() {
		_, _, err = p.Get("user.image")
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	})
	quickly(func() {
		_, err = p.List()
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	})
	quickly(func() { assert.ErrorIs(t, p.Remove("user.image"), context.DeadlineExceeded) })
	quickly(func() { assert.Equal(t, encodeID("user.image"), p.ID("user.image")) })
}

func TestGridFS_ReadLeavesNoCursorOpen(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()
	avatar, err := p.Put("user1", strings.NewReader("newest picture"))
	require.NoError(t, err)
	older := make([]any, 200)
	for i := range older {
		older[i] = bson.M{"filename": avatar, "uploadDate": time.Unix(int64(i), 0)}
	}
	_, err = p.db.Collection("ava_fs.files").InsertMany(t.Context(), older)
	require.NoError(t, err)

	var opened, closed atomic.Int32
	monitored := prepMonitoredGFStore(t, &event.CommandMonitor{Succeeded: func(_ context.Context, e *event.CommandSucceededEvent) {
		if e.CommandName == "find" && e.Reply.Lookup("cursor", "id").Int64() != 0 {
			opened.Add(1)
		}
		if e.CommandName == "killCursors" {
			closed.Add(1)
		}
	}})

	assert.Equal(t, hash([]byte("newest picture"), encodeID("user1")), monitored.ID(avatar))
	assert.Equal(t, closed.Load(), opened.Load(), "cursors left open by ID")

	rd, _, err := monitored.Get(avatar)
	require.NoError(t, err)
	data, err := io.ReadAll(rd)
	require.NoError(t, err)
	assert.Equal(t, "newest picture", string(data))
	assert.Equal(t, closed.Load(), opened.Load(), "cursors left open by Get")
}

func TestGridFS_GetSharesDeadline(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()
	avatar, err := p.Put("user1", strings.NewReader("some picture"))
	require.NoError(t, err)

	var deadlines []time.Time
	monitored := prepMonitoredGFStore(t, &event.CommandMonitor{Started: func(ctx context.Context, e *event.CommandStartedEvent) {
		if e.CommandName == "find" {
			deadline, _ := ctx.Deadline()
			deadlines = append(deadlines, deadline)
		}
	}})
	_, _, err = monitored.Get(avatar)
	require.NoError(t, err)
	require.Len(t, deadlines, 3, "revision, file and chunks")
	assert.False(t, deadlines[0].IsZero())
	assert.Equal(t, deadlines[0], deadlines[1])
	assert.Equal(t, deadlines[0], deadlines[2])
}

func TestGridFS_GetFailedDownload(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()
	avatar, err := p.Put("user1", strings.NewReader("some picture"))
	require.NoError(t, err)
	_, err = p.db.Collection("ava_fs.chunks").DeleteMany(t.Context(), bson.M{})
	require.NoError(t, err)

	reader, size, err := p.Get(avatar)
	require.ErrorContains(t, err, "can't read avatar "+avatar)
	require.NotErrorIs(t, err, gridfs.ErrFileNotFound)
	assert.Nil(t, reader)
	assert.Zero(t, size)
}

func TestGridFS_NoReadLimitWithoutTimeout(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	defer p.Close()
	unlimited := NewGridFS(p.client, "test", "ava_fs", 0)

	avatar, err := unlimited.Put("user1", strings.NewReader("some picture"))
	require.NoError(t, err)
	rd, size, err := unlimited.Get(avatar)
	require.NoError(t, err)
	assert.Equal(t, 12, size)
	data, err := io.ReadAll(rd)
	require.NoError(t, err)
	assert.Equal(t, "some picture", string(data))
	assert.NotEqual(t, encodeID(avatar), unlimited.ID(avatar))
	l, err := unlimited.List()
	require.NoError(t, err)
	assert.Equal(t, []string{avatar}, l)
	require.NoError(t, unlimited.Remove(avatar))
}

// TestGridFS_ClosedStore covers the error paths of a store whose client is gone: the
// lookups have to report the failure instead of pretending the avatar is missing.
func TestGridFS_ClosedStore(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	avatar, err := p.Put("user1", strings.NewReader("some picture bin data"))
	require.NoError(t, err)
	require.NoError(t, p.Close())

	_, err = p.Put("user1", strings.NewReader("some picture bin data"))
	assert.Error(t, err)
	assert.Error(t, p.Remove(avatar))
	_, _, err = p.Get(avatar)
	assert.Error(t, err)
	_, err = p.List()
	assert.Error(t, err)
	assert.Equal(t, encodeID(avatar), p.ID(avatar), "fallback id when the lookup fails")
}

func TestGridFS_DoubleClose(t *testing.T) {
	if _, ok := os.LookupEnv("ENABLE_MONGO_TESTS"); !ok {
		t.Skip("ENABLE_MONGO_TESTS env variable is not set")
	}
	p := prepGFStore(t)
	assert.NoError(t, p.Close())
	assert.NoError(t, p.Close(), "second call should not result in panic or errors")
}

func prepGFStore(t *testing.T) *GridFS {
	const timeout = time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	client, err := mongo.Connect(ctx, options.Client().ApplyURI("mongodb://localhost:27017").SetConnectTimeout(timeout))
	require.NoError(t, err)

	_ = client.Database("test").Collection("ava_fs.chunks").Drop(ctx)
	_ = client.Database("test").Collection("ava_fs.files").Drop(ctx)

	return NewGridFS(client, "test", "ava_fs", time.Second)
}

func prepMonitoredGFStore(t *testing.T, monitor *event.CommandMonitor) *GridFS {
	client, err := mongo.Connect(t.Context(), options.Client().ApplyURI("mongodb://localhost:27017").SetMonitor(monitor))
	require.NoError(t, err)
	p := NewGridFS(client, "test", "ava_fs", time.Second)
	t.Cleanup(func() { assert.NoError(t, p.Close()) })
	return p
}
