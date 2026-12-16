package ncmesh_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	ncmesh "github.com/norma-core/ncmesh/src/shared/meshgo"
)

func ExampleEndpoint() {
	root, err := os.MkdirTemp("", "ncmesh-example-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(root)
	client, err := ncmesh.Open(ncmesh.Config{StateDir: root + "/client", Listen: "127.0.0.1:0"})
	if err != nil {
		panic(err)
	}
	defer client.Close()
	server, err := ncmesh.Open(ncmesh.Config{
		StateDir: root + "/server", Listen: "127.0.0.1:0",
	})
	if err != nil {
		panic(err)
	}
	defer server.Close()
	listener, err := server.Listen(17)
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	context.AfterFunc(ctx, func() { listener.Close() })
	share, err := server.CreateInvite(time.Minute, true, false)
	if err != nil {
		panic(err)
	}
	out, err := client.Dial(ctx, share, 17, server.LocalAddr().String())
	if err != nil {
		panic(err)
	}
	defer out.Close()
	in, err := listener.Accept()
	if err != nil {
		panic(err)
	}
	defer in.Close()
	deadline, _ := ctx.Deadline()
	in.SetDeadline(deadline)
	out.SetDeadline(deadline)
	if _, err = io.WriteString(out, "hello"); err != nil {
		panic(err)
	}
	var data [5]byte
	if _, err = io.ReadFull(in, data[:]); err != nil {
		panic(err)
	}
	fmt.Println(string(data[:]))
	// Output: hello
}
