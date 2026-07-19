//! Memory-management primitives (hosted model).
//!
//! In the real kernel these map directly to physical pages + four/five-level
//! page tables.  Here we model them as simple structures so that higher
//! layers (VFS, proc) have the right shape of API.

use std::collections::BTreeMap;

/// A physical page frame (4 KiB).
#[derive(Debug, Clone)]
pub struct PageFrame {
    pub pfn: u64,
    pub data: Box<[u8; 4096]>,
}

/// A virtual-memory area inside an address space.
#[derive(Debug, Clone)]
pub struct Vma {
    pub start:    u64,
    pub end:      u64,
    pub prot:     Prot,
    pub writable: bool,
    pub cow:      bool,
}

bitflags::bitflags! {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub struct Prot: u8 {
        const READ  = 0b001;
        const WRITE = 0b010;
        const EXEC  = 0b100;
    }
}

/// Per-process address space.
#[derive(Debug, Default)]
pub struct AddressSpace {
    pub vmas:    BTreeMap<u64, Vma>,
    pub mappings:BTreeMap<u64, PageFrame>, // vaddr -> frame
    pub next_vaddr: u64,
    pub kaslr_seed: u64,
}

impl AddressSpace {
    pub fn new(aslr_seed: u64) -> Self {
        Self {
            vmas: BTreeMap::new(),
            mappings: BTreeMap::new(),
            next_vaddr: 0x40_0000, // traditional x86_64 load base
            kaslr_seed: aslr_seed,
        }
    }

    /// Map `pages` anonymous pages at a free VA; returns the start VA.
    pub fn mmap_anon(&mut self, pages: u64, prot: Prot) -> u64 {
        let start = self.next_vaddr ^ (self.kaslr_seed & 0xfffff000);
        self.next_vaddr += pages * 4096;
        self.vmas.insert(start, Vma {
            start,
            end: start + pages * 4096,
            prot,
            writable: prot.contains(Prot::WRITE),
            cow: false,
        });
        start
    }

    /// Enforce W^X: any new VMA must not be both WRITE and EXEC.
    pub fn check_wx(&self) -> Result<(), &'static str> {
        for vma in self.vmas.values() {
            if vma.writable && vma.prot.contains(Prot::EXEC) {
                return Err("W^X violation");
            }
        }
        Ok(())
    }
}

#[test]
fn wx_enforced() {
    let mut a = AddressSpace::new(0xcafebabe);
    a.mmap_anon(1, Prot::WRITE | Prot::EXEC);
    assert!(a.check_wx().is_err());
}
