// Command coordinator is the NEXUS Control Plane server.
//
// Architecture:
//   - Modular Monolith following Layered Architecture:
//     Controller (handler) -> Service (service) -> Repository (repository) -> DB (db).
//   - Manages file metadata, chunk placement, replica health state, and adaptive replication.
//   - Never touches plaintext file data or encrypted chunk payloads directly (Control Plane only).
package main

import "fmt"

func main() {
	fmt.Println("nexus coordinator: not implemented (checkpoint 0)")
}
