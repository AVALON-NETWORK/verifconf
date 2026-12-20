// SPDX-License-Identifier: MIT

//! verifconf : contrôle statique de `sshd_config` et de `sudoers`.
//!
//! Prototype en Rust ordinaire, écrit pour être porté en Rattle : boucles sur
//! indices, pas de fermetures ni de chaînes d'itérateurs, aucune allocation
//! hors du vecteur de constats. Les analyses ne lisent qu'une tranche d'octets.

pub mod commun;
pub mod sshd;
pub mod sudoers;

pub use commun::{Constat, Gravite, Regle};
