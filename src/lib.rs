//! Holds one program that nobody has read: no network, only named folders, limits, and an end that takes
//! everything with it. One process of this program holds one run, so a crash here costs one run and
//! never the app.

pub mod asks;
pub mod disk;
pub mod folder;
pub mod output;
pub mod proven;
pub mod run;
pub mod system;
pub mod words;
