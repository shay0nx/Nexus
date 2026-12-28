// Command storagenode is a stateless NEXUS Data Plane HTTP worker.
//
// Architecture:
//   - Independent stateless HTTP server storing opaque encrypted chunks in a local disk directory.
//   - Clients upload and download encrypted chunks directly to/from Storage Nodes, bypassing the Coordinator.
package main

import "fmt"

func main() {
	fmt.Println("nexus storagenode: not implemented (checkpoint 0)")
}
