pub mod actors;
pub mod hidden;
pub mod people;
pub mod register;
pub mod rights;
pub mod shares;

use orchard_core::errors::Result;
use orchard_core::registry::{load_checked_register, Register};
use orchard_core::store::Store;

/// Loads the verified key register from a store.
pub fn register_of(store: &Store) -> Result<Register> {
    load_checked_register(&store.records, &store.id, &store.genesis.owner)
}
