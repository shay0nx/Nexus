// Package repository defines persistence abstractions and SQLite implementations for Coordinator metadata.
//
// [SADP: DIP - Dependency Inversion Principle] (planned) Services depend on MetadataRepository rather than concrete SQLite types.
// [SADP: OCP - Open/Closed Principle] (planned) New storage backends or proxies can be introduced without modifying service code.
// [SADP: ISP - Interface Segregation Principle] (planned) May be split into focused reader/writer metadata interfaces as needed.
package repository

// MetadataRepository defines the contract for persisting and querying file, chunk, and node metadata.
type MetadataRepository interface{}
