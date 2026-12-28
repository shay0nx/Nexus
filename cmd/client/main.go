// Command client is the NEXUS zero-knowledge CLI client.
//
// Architecture:
//   - Performs all encryption, PURBS padding, chunking, and manifest signing locally.
//   - Communicates with the Coordinator for metadata/placement and transfers encrypted chunks
//     directly to/from Storage Nodes over HTTP.
package main

import "fmt"

func main() {
	fmt.Println("nexus client: not implemented (checkpoint 0)")
}
