package logger

import (
	"bytes"
	"fmt"
	"log"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLogger(t *testing.T) {
	buff := bytes.NewBufferString("")
	lg := Func(func(format string, args ...any) {
		fmt.Fprintf(buff, format, args...)
	})

	lg.Logf("blah %s %d something", "str", 123)
	assert.Equal(t, "blah str 123 something", buff.String())

	Std.Logf("blah %s %d something", "str", 123)
	Std.Logf("[DEBUG] auth failed, %s", fmt.Errorf("blah blah"))
}

func TestStd(t *testing.T) {
	buff := bytes.NewBufferString("")
	defer log.SetOutput(log.Writer())
	log.SetOutput(buff)

	Std.Logf("blah %s %d something", "str", 123)
	assert.True(t, strings.HasSuffix(buff.String(), "blah str 123 something\n"), buff.String())
}

func TestNoOp(t *testing.T) {
	buff := bytes.NewBufferString("")
	defer log.SetOutput(log.Writer())
	log.SetOutput(buff)

	NoOp.Logf("blah %s %d something", "str", 123)
	assert.Equal(t, "", buff.String())
}
