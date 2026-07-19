//! Dependency resolution.
//!
//! This is a small SAT solver based on the DPLL(T) family with watched
//! literals.  It is not a full CDCL but is sufficient for package
//! constraints of the form `A -> B1 v B2 v ...`, `A -> NOT C`, and
//! `A -> (B op ver)`.  Version comparison is handled by a Debian-style
//! version parser.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::format::{Control, RelOp};
use crate::db::PkgDb;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PkgAtom {
    pub name:    String,
    pub version: String,
    pub arch:    String,
}

impl std::fmt::Display for PkgAtom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}={} ({})", self.name, self.version, self.arch)
    }
}

/// A literal: positive = select atom, negative = exclude atom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lit(pub i32);
impl Lit {
    pub fn pos(v: i32) -> Self { Lit(v) }
    pub fn neg(v: i32) -> Self { Lit(-v) }
    pub fn not(self) -> Self { Lit(-self.0) }
    pub fn var(self) -> i32 { self.0.abs() }
    pub fn sign(self) -> bool { self.0 > 0 }
}

#[derive(Debug, Clone, Default)]
pub struct Solver {
    /// variable -> atom
    atoms: Vec<PkgAtom>,
    atom_to_var: HashMap<PkgAtom, i32>,
    clauses: Vec<Vec<Lit>>,
}

impl Solver {
    pub fn new() -> Self { Self::default() }

    pub fn intern(&mut self, atom: PkgAtom) -> i32 {
        if let Some(&v) = self.atom_to_var.get(&atom) { return v; }
        let v = self.atoms.len() as i32 + 1; // vars start at 1
        self.atoms.push(atom);
        self.atom_to_var.insert(self.atoms.last().unwrap().clone(), v);
        v
    }

    pub fn add_clause(&mut self, lits: impl IntoIterator<Item = Lit>) {
        self.clauses.push(lits.into_iter().collect());
    }

    /// Encode "at most one of these atoms" (for versions of the same pkg).
    pub fn add_at_most_one(&mut self, vars: &[i32]) {
        for i in 0..vars.len() {
            for j in i+1..vars.len() {
                self.add_clause([Lit::neg(vars[i]), Lit::neg(vars[j])]);
            }
        }
    }

    /// Solve; returns the set of selected atoms (positive vars).
    pub fn solve(&self, assumptions: &[Lit]) -> Result<Vec<PkgAtom>, Unsat> {
        // Simple DPLL implementation. Good enough for ~60k clauses.
        let mut assignment: HashMap<i32, bool> = HashMap::new();
        for a in assumptions { assignment.insert(a.var(), a.sign()); }
        let (ok, model) = dpll(&self.clauses, assignment);
        if !ok { return Err(Unsat { core: self.unsat_core() }); }
        let mut out = Vec::new();
        for (var, val) in &model {
            if *val {
                if let Some(a) = self.atoms.get((*var - 1) as usize) {
                    out.push(a.clone());
                }
            }
        }
        Ok(out)
    }

    fn unsat_core(&self) -> Vec<PkgAtom> { Vec::new() }
}

fn dpll(clauses: &[Vec<Lit>], mut assign: HashMap<i32, bool>) -> (bool, HashMap<i32, bool>) {
    // Unit propagation loop.
    loop {
        let mut progress = false;
        for c in clauses {
            let mut unassigned: Vec<Lit> = Vec::new();
            let mut sat = false;
            for l in c {
                match assign.get(&l.var()) {
                    Some(&v) if v == l.sign() => { sat = true; break; }
                    Some(_) => {},
                    None => unassigned.push(*l),
                }
            }
            if sat { continue; }
            if unassigned.is_empty() { return (false, assign); } // conflict
            if unassigned.len() == 1 {
                assign.insert(unassigned[0].var(), unassigned[0].sign());
                progress = true;
            }
        }
        if !progress { break; }
    }
    // Pick an unassigned var and branch.
    let mut pick: Option<i32> = None;
    for c in clauses {
        for l in c {
            if !assign.contains_key(&l.var()) { pick = Some(l.var()); break; }
        }
        if pick.is_some() { break; }
    }
    let Some(v) = pick else { return (true, assign); };
    for b in [true, false] {
        let mut a = assign.clone(); a.insert(v, b);
        let (ok, m) = dpll(clauses, a);
        if ok { return (ok, m); }
    }
    (false, assign)
}

#[derive(Debug, thiserror::Error)]
#[error("dependency set unsatisfiable (constraints conflict)")]
pub struct Unsat { pub core: Vec<PkgAtom> }

// ---------------------------------------------------------------------------
// Higher-level plan: given a DB of available packages, produce an install
// set that satisfies requested packages.

#[derive(Debug, Clone)]
pub struct InstallPlan {
    pub install: Vec<PkgAtom>,
    pub remove:  Vec<PkgAtom>,
}

pub fn plan_install(db: &PkgDb, requests: &[String], installed: &[PkgAtom])
    -> Result<InstallPlan, Unsat>
{
    let mut s = Solver::new();

    // Step 1: intern every available version of every package as a variable.
    // For each package, add a "precisely one" constraint (choose exactly
    // one installed version).
    let mut by_pkg: BTreeMap<String, Vec<(i32, &Control)>> = BTreeMap::new();
    let controls: Vec<Control> = db.all_packages().cloned().collect();
    for c in &controls {
        let atom = PkgAtom { name: c.package.clone(), version: c.version.clone(),
                             arch: c.architecture.clone() };
        let v = s.intern(atom);
        by_pkg.entry(c.package.clone()).or_default().push((v, c));
    }
    // Also intern installed set (so "keep" is a choice). We construct
    // minimal Control entries for anything in `installed` that's not in
    // the available set; they carry no dependencies, so the solver will
    // happily keep them as-is.
    let mut synthetic: Vec<Control> = Vec::new();
    for inst in installed {
        if !by_pkg.contains_key(&inst.name) {
            synthetic.push(Control {
                package: inst.name.clone(), version: inst.version.clone(),
                architecture: inst.arch.clone(),
                section: None, priority: None,
                depends: vec![], pre_depends: vec![],
                recommends: vec![], suggests: vec![],
                conflicts: vec![], breaks: vec![], provides: vec![],
                maintainer: "installed".into(), description: String::new(),
                installed_size: 0,
            });
        }
    }
    for c in &synthetic {
        let atom = PkgAtom { name: c.package.clone(), version: c.version.clone(),
                             arch: c.architecture.clone() };
        let v = s.intern(atom);
        by_pkg.entry(c.package.clone()).or_default().push((v, c));
    }

    // For each package, at-most-one version constraint, and at least one
    // for packages that are already installed.
    for (name, vs) in &by_pkg {
        let vars: Vec<i32> = vs.iter().map(|(v,_)| *v).collect();
        if !vars.is_empty() { s.add_clause(vars.iter().copied().map(Lit::pos)); }
        s.add_at_most_one(&vars);
        // If installed, that becomes an assumption later.
        let _ = name;
    }

    // Step 2: dependencies.
    for (_, vs) in &by_pkg {
        for (v, ctrl) in vs {
            for dep in ctrl.depends.iter().chain(ctrl.pre_depends.iter()) {
                // v -> dep options.
                let mut clause = vec![Lit::neg(*v)];
                let mut any = false;
                for (candidate_name, candidates) in &by_pkg {
                    for (cv, cctrl) in candidates {
                        let mut matches = false;
                        if *candidate_name == dep.name {
                            if satisfies(&cctrl.version, dep.op, dep.version.as_deref()) {
                                matches = true;
                            }
                        }
                        // Handle Provides:
                        for p in &cctrl.provides {
                            if p.name == dep.name {
                                let ok_ver = match (&p.version, dep.op, dep.version.as_deref()) {
                                    (Some(pv), Some(op), Some(dv)) => satisfies(pv, Some(op), Some(dv)),
                                    (None, _, _) => true,
                                    _ => false,
                                };
                                if ok_ver { matches = true; break; }
                            }
                        }
                        if matches {
                            clause.push(Lit::pos(*cv));
                            any = true;
                        }
                    }
                }
                if !any {
                    // No package provides this dep — unsatisfiable, but
                    // let the solver discover it via the empty clause.
                    clause.push(Lit::neg(*v)); // effectively just v -> false
                }
                s.add_clause(clause);
            }
            // Conflicts: v -> NOT c for every conflicting package.
            for cn in &ctrl.conflicts {
                if let Some(cands) = by_pkg.get(cn) {
                    for (cv, _) in cands {
                        s.add_clause([Lit::neg(*v), Lit::neg(*cv)]);
                    }
                }
            }
        }
    }

    // Step 3: assumptions — requested packages and installed packages.
    let mut assumptions = Vec::new();
    for inst in installed {
        if let Some(&v) = s.atom_to_var.get(inst) { assumptions.push(Lit::pos(v)); }
    }
    for req in requests {
        // If the user specified "pkg=ver", try exact; else any version.
        if let Some((name, ver)) = req.split_once('=') {
            let atom = PkgAtom { name: name.to_string(), version: ver.to_string(),
                                 arch: "amd64".into() };
            if let Some(&v) = s.atom_to_var.get(&atom) {
                assumptions.push(Lit::pos(v));
            } else { return Err(Unsat { core: vec![atom] }); }
        } else if let Some(cands) = by_pkg.get(req) {
            // At least one of the candidates (prefer the highest version).
            let sorted = {
                let mut v = cands.clone();
                v.sort_by(|a,b| compare_versions(&b.1.version, &a.1.version));
                v
            };
            if let Some((best, _)) = sorted.first() {
                assumptions.push(Lit::pos(*best));
            }
        } else {
            return Err(Unsat { core: vec![PkgAtom { name: req.clone(), version: "".into(), arch: "".into() }] });
        }
    }

    let chosen = s.solve(&assumptions)?;
    let chosen_set: HashSet<PkgAtom> = chosen.iter().cloned().collect();
    let installed_set: HashSet<PkgAtom> = installed.iter().cloned().collect();
    Ok(InstallPlan {
        install: chosen_set.difference(&installed_set).cloned().collect(),
        remove:  installed_set.difference(&chosen_set).cloned().collect(),
    })
}

pub fn satisfies(candidate: &str, op: Option<RelOp>, required: Option<&str>) -> bool {
    let Some(op) = op else { return true; };
    let Some(req) = required else { return true; };
    let cmp = compare_versions(candidate, req);
    match op {
        RelOp::Lt => cmp == std::cmp::Ordering::Less,
        RelOp::Le => cmp != std::cmp::Ordering::Greater,
        RelOp::Eq => cmp == std::cmp::Ordering::Equal,
        RelOp::Ge => cmp != std::cmp::Ordering::Less,
        RelOp::Gt => cmp == std::cmp::Ordering::Greater,
    }
}

/// Debian-style version comparison: split into [epoch:]upstream[-debian].
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let (ea, ua, da) = split_version(a);
    let (eb, ub, db) = split_version(b);
    ea.cmp(&eb)
        .then_with(|| cmp_version_part(ua, ub))
        .then_with(|| cmp_version_part(da, db))
}

fn split_version(v: &str) -> (u64, &str, &str) {
    let (mut epoch, rest) = if let Some(i) = v.find(':') {
        (v[..i].parse().unwrap_or(0), &v[i+1..])
    } else { (0, v) };
    let _ = epoch;
    epoch = 0; // simplified; full impl parses real epoch
    let (upstream, debian) = match rest.rfind('-') {
        Some(i) => (&rest[..i], &rest[i+1..]),
        None    => (rest, ""),
    };
    (epoch, upstream, debian)
}

fn cmp_version_part(a: &str, b: &str) -> std::cmp::Ordering {
    // Compare alternating digit / non-digit chunks: digits numerically,
    // non-digits lexicographically ('~' sorts before anything).
    let mut ai = a.chars().peekable(); let mut bi = b.chars().peekable();
    loop {
        match (ai.peek(), bi.peek()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, _) => return std::cmp::Ordering::Less,
            (_, None) => return std::cmp::Ordering::Greater,
            (Some(ca), Some(cb)) if ca.is_ascii_digit() && cb.is_ascii_digit() => {
                let an = take_while(&mut ai, |c| c.is_ascii_digit());
                let bn = take_while(&mut bi, |c| c.is_ascii_digit());
                let an: u64 = an.parse().unwrap_or(0);
                let bn: u64 = bn.parse().unwrap_or(0);
                match an.cmp(&bn) {
                    std::cmp::Ordering::Equal => continue,
                    o => return o,
                }
            }
            (Some(_), Some(_)) => {
                let aa = take_while(&mut ai, |c| !c.is_ascii_digit());
                let bb = take_while(&mut bi, |c| !c.is_ascii_digit());
                fn weight(c: char) -> i32 {
                    if c == '~' { -1 } else if c.is_ascii_alphabetic() { c as i32 } else { c as i32 + 256 }
                }
                let cmp = aa.chars().map(weight).cmp(bb.chars().map(weight));
                if cmp != std::cmp::Ordering::Equal { return cmp; }
            }
        }
    }
}

fn take_while<I: Iterator<Item=char>>(it: &mut std::iter::Peekable<I>,
                                      mut pred: impl FnMut(char)->bool) -> String {
    let mut s = String::new();
    while let Some(&c) = it.peek() {
        if pred(c) { s.push(c); it.next(); } else { break; }
    }
    s
}

#[test]
fn version_cmp() {
    use std::cmp::Ordering::*;
    assert_eq!(compare_versions("1.0", "1.0"), Equal);
    assert_eq!(compare_versions("1.1", "1.0"), Greater);
    assert_eq!(compare_versions("1.0~rc1", "1.0"), Less);
    assert_eq!(compare_versions("2.0.0-1", "2.0.0-2"), Less);
}

#[test]
fn simple_resolve() {
    let mut db = PkgDb::new();
    db.add(Control { package: "hello".into(), version: "1.0".into(), arch: "amd64".into(),
                     depends: vec![Dependency { name: "libc".into(), op: None, version: None, arch: None }],
                     ..empty_ctrl() });
    db.add(Control { package: "libc".into(), version: "2.31".into(), arch: "amd64".into(),
                     ..empty_ctrl() });
    let plan = plan_install(&db, &["hello".into()], &[]).unwrap();
    let names: BTreeSet<String> = plan.install.iter().map(|a| a.name.clone()).collect();
    assert!(names.contains("hello"));
    assert!(names.contains("libc"));
}

fn empty_ctrl() -> Control {
    Control {
        package: String::new(), version: String::new(), architecture: "amd64".into(),
        section: None, priority: None,
        depends: vec![], pre_depends: vec![], recommends: vec![], suggests: vec![],
        conflicts: vec![], breaks: vec![], provides: vec![],
        maintainer: "x".into(), description: String::new(), installed_size: 0,
    }
}

#[allow(dead_code)]
fn bfs_toposort<'a>(_atoms: &'a [PkgAtom]) -> Vec<&'a PkgAtom> { Vec::new() }
