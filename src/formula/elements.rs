//! Element mapping from malware categories to periodic table symbols.
//!
//! Maps finding categories to real periodic table elements for visualization
//! in molecular viewers like MolView or Three.js.
//!
//! Mnemonic guide for security engineers reading formulas:
//!
//! Top-level: O(bjectives) H(micro-behaviors) Md(metadata) K(nown) Th(ird-party)
//!
//! Objectives:  Al(anti-analysis) As(anti-static) C(2/c&c) Ca(credential-access)
//!   Co(llection) Dy(discoverY) Er(vasion) Eu(xfiltration) I(mpact) La(teral)
//!   P(ersistence) Pr(ivilege) S(upply-chain) Xe(xecution)
//!
//! Micro-behaviors: Br(owser-extension) Cm(comms) Cr(ypto) Db(data) Ds(dylib/shared)
//!   F(ilesystem) Hf(hardware) Mg(memory) Mt(metaprogramming) N(etwork)
//!   Os(operating-system) Po(process) Rg(revision-control/git) Ti(me) U(I)
//!
//! Metadata: Ar(ch) Bi(nary) Bk(build) He(hardening) In(import)
//!   Ir(image) Ne(archive) Pa(ckage) Pd(ocument) Pm(ermission) Pt(lang)
//!   Re(gistry) Si(gnature) Ts(installer) V(endor)
//!
//! Well-known: Am(pp) Cs(CheatS) Ga(me) Li(b) Lu(duaL-Use) Mc(malware-code) Nd(uNwanteD)
//!   Te(ool)
//!
//! Every second-level traits directory has an element, except those
//! `super::EXCLUDED` leaves out of the formula and the vendor names under
//! third-party, which `Th` counts without naming.

/// Atomic number and symbol for a periodic table element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Element {
    /// Atomic number (1-118)
    pub(crate) number: u8,
    /// Element symbol (1-2 chars)
    pub(crate) symbol: &'static str,
    /// Full element name
    pub(crate) name: &'static str,
}

impl Element {
    const fn new(number: u8, symbol: &'static str, name: &'static str) -> Self {
        Self {
            number,
            symbol,
            name,
        }
    }
}

// ── Top-level categories ────────────────────────────────────────────────────

/// O for Objectives.
pub(crate) const OXYGEN: Element = Element::new(8, "O", "Oxygen");
/// H for micro-behaviors (small and common, like hydrogen).
pub(crate) const HYDROGEN_MICRO: Element = Element::new(1, "H", "Hydrogen");
/// Md for MetaData.
pub(crate) const MENDELEVIUM: Element = Element::new(101, "Md", "Mendelevium");
/// K for Known (well-known malware/tools).
pub(crate) const POTASSIUM: Element = Element::new(19, "K", "Potassium");
/// Th for THird-party signatures.
pub(crate) const THORIUM: Element = Element::new(90, "Th", "Thorium");

// ── Objective subcategories ─────────────────────────────────────────────────

/// Al for Anti-anaLysis.
pub(crate) const ALUMINUM: Element = Element::new(13, "Al", "Aluminum");
/// As for Anti-Static.
pub(crate) const ARSENIC: Element = Element::new(33, "As", "Arsenic");
/// C for C2 / Command-and-control.
pub(crate) const CARBON: Element = Element::new(6, "C", "Carbon");
/// Co for COllection.
pub(crate) const COBALT: Element = Element::new(27, "Co", "Cobalt");
/// Ca for Credential-Access.
pub(crate) const CALCIUM: Element = Element::new(20, "Ca", "Calcium");
/// Dy for DiscoverY.
pub(crate) const DYSPROSIUM: Element = Element::new(66, "Dy", "Dysprosium");
/// Er for Evasion.
pub(crate) const ERBIUM: Element = Element::new(68, "Er", "Erbium");
/// Eu for Exfiltration.
pub(crate) const EUROPIUM: Element = Element::new(63, "Eu", "Europium");
/// I for Impact.
pub(crate) const IODINE: Element = Element::new(53, "I", "Iodine");
/// La for LAteral-movement.
pub(crate) const LANTHANUM: Element = Element::new(57, "La", "Lanthanum");
/// P for Persistence.
pub(crate) const PHOSPHORUS: Element = Element::new(15, "P", "Phosphorus");
/// Pr for PRivilege-escalation.
pub(crate) const PRASEODYMIUM: Element = Element::new(59, "Pr", "Praseodymium");
/// S for Supply-chain.
pub(crate) const SULFUR: Element = Element::new(16, "S", "Sulfur");
/// Xe for eXEcution.
pub(crate) const XENON: Element = Element::new(54, "Xe", "Xenon");

// ── Micro-behavior subcategories ────────────────────────────────────────────

/// Br for BRowser-extension.
pub(crate) const BROMINE: Element = Element::new(35, "Br", "Bromine");
/// Cm for CoMms/communications.
pub(crate) const CURIUM: Element = Element::new(96, "Cm", "Curium");
/// Cr for CRypto.
pub(crate) const CHROMIUM: Element = Element::new(24, "Cr", "Chromium");
/// Db for Data(Base).
pub(crate) const DUBNIUM: Element = Element::new(105, "Db", "Dubnium");
/// Ds for Dylib/Dynamic-Shared.
pub(crate) const DARMSTADTIUM: Element = Element::new(110, "Ds", "Darmstadtium");
/// F for Filesystem.
pub(crate) const FLUORINE: Element = Element::new(9, "F", "Fluorine");
/// Hf for HardFare → Hardware.
pub(crate) const HAFNIUM: Element = Element::new(72, "Hf", "Hafnium");
/// Mg for MeMory.
pub(crate) const MAGNESIUM: Element = Element::new(12, "Mg", "Magnesium");
/// Mt for MeTaprogramming.
pub(crate) const MEITNERIUM: Element = Element::new(109, "Mt", "Meitnerium");
/// N for Network.
pub(crate) const NITROGEN: Element = Element::new(7, "N", "Nitrogen");
/// Os for Operating System.
pub(crate) const OSMIUM: Element = Element::new(76, "Os", "Osmium");
/// Po for PrOcess.
pub(crate) const POLONIUM: Element = Element::new(84, "Po", "Polonium");
/// Rg for Revision control (Git).
pub(crate) const ROENTGENIUM: Element = Element::new(111, "Rg", "Roentgenium");
/// Ti for TIme.
pub(crate) const TITANIUM: Element = Element::new(22, "Ti", "Titanium");
/// U for UI.
pub(crate) const URANIUM: Element = Element::new(92, "U", "Uranium");

// ── Metadata subcategories ──────────────────────────────────────────────────

/// Ar for ARchitecture.
pub(crate) const ARGON: Element = Element::new(18, "Ar", "Argon");
/// Bi for BInary.
pub(crate) const BISMUTH: Element = Element::new(83, "Bi", "Bismuth");
/// Bk for Build (Kit).
pub(crate) const BERKELIUM: Element = Element::new(97, "Bk", "Berkelium");
/// Pd for PDF/Document.
pub(crate) const PALLADIUM: Element = Element::new(46, "Pd", "Palladium");
/// He for HardEning.
pub(crate) const HELIUM: Element = Element::new(2, "He", "Helium");
/// In for Import.
pub(crate) const INDIUM: Element = Element::new(49, "In", "Indium");
/// Ir for Image.
pub(crate) const IRIDIUM: Element = Element::new(77, "Ir", "Iridium");
/// Pt for lang (precious metal, like Au/Ag).
pub(crate) const PLATINUM: Element = Element::new(78, "Pt", "Platinum");
/// Ne for archive (Ar went to arch).
pub(crate) const NEON: Element = Element::new(10, "Ne", "Neon");
/// Pa for PAckage.
pub(crate) const PROTACTINIUM: Element = Element::new(91, "Pa", "Protactinium");
/// Pm for PerMission.
pub(crate) const PROMETHIUM: Element = Element::new(61, "Pm", "Promethium");
/// Re for REgistry.
pub(crate) const RHENIUM: Element = Element::new(75, "Re", "Rhenium");
/// Si for SIgnature.
pub(crate) const SILICON: Element = Element::new(14, "Si", "Silicon");
/// Ts for insTaller.
pub(crate) const TENNESSINE: Element = Element::new(117, "Ts", "Tennessine");
/// V for Vendor.
pub(crate) const VANADIUM: Element = Element::new(23, "V", "Vanadium");

// ── Well-known subcategories ────────────────────────────────────────────────

/// Am for APplication (Americium).
pub(crate) const AMERICIUM: Element = Element::new(95, "Am", "Americium");
/// Cs for CheatS (Cesium).
pub(crate) const CESIUM: Element = Element::new(55, "Cs", "Cesium");
/// Ga for GAme.
pub(crate) const GALLIUM: Element = Element::new(31, "Ga", "Gallium");
/// Li for LIb.
pub(crate) const LITHIUM: Element = Element::new(3, "Li", "Lithium");
/// Lu for duaL-Use.
pub(crate) const LUTETIUM: Element = Element::new(71, "Lu", "Lutetium");
/// Mc for Malicious-Code → malware (synthetic transuranic, fits the
/// engineered-toxin theme).
pub(crate) const MOSCOVIUM: Element = Element::new(115, "Mc", "Moscovium");
/// Nd for uNwanteD.
pub(crate) const NEODYMIUM: Element = Element::new(60, "Nd", "Neodymium");
/// Te for Tool (Tellurium retained from the prior `tools` mapping).
pub(crate) const TELLURIUM: Element = Element::new(52, "Te", "Tellurium");
// Note: well-known/lib reuses LITHIUM (Li) — same concept as metadata/library,
// disambiguated by parent (K vs Md) in the formula.

// ── Lookup ──────────────────────────────────────────────────────────────────

/// The element for the second-level traits directory `top/sub`, such as
/// `micro-behaviors/network`, or `None` when the formula does not name it.
///
/// Keyed by both segments: the same name means different things under
/// different parents (`micro-behaviors/network` vs `objectives/discovery/network`).
#[must_use]
pub(crate) fn category_to_element(top: &str, sub: &str) -> Option<Element> {
    Some(match (top, sub) {
        ("objectives", "anti-analysis") => ALUMINUM,
        ("objectives", "anti-static") => ARSENIC,
        ("objectives", "collection") => COBALT,
        ("objectives", "command-and-control") => CARBON,
        ("objectives", "credential-access") => CALCIUM,
        ("objectives", "discovery") => DYSPROSIUM,
        ("objectives", "evasion") => ERBIUM,
        ("objectives", "execution") => XENON,
        ("objectives", "exfiltration") => EUROPIUM,
        ("objectives", "impact") => IODINE,
        ("objectives", "lateral-movement") => LANTHANUM,
        ("objectives", "persistence") => PHOSPHORUS,
        ("objectives", "privilege-escalation") => PRASEODYMIUM,
        ("objectives", "supply-chain") => SULFUR,

        ("micro-behaviors", "browser-extension") => BROMINE,
        ("micro-behaviors", "communications") => CURIUM,
        ("micro-behaviors", "crypto") => CHROMIUM,
        ("micro-behaviors", "data") => DUBNIUM,
        ("micro-behaviors", "dylib") => DARMSTADTIUM,
        ("micro-behaviors", "fs") => FLUORINE,
        ("micro-behaviors", "hardware") => HAFNIUM,
        ("micro-behaviors", "mem") => MAGNESIUM,
        ("micro-behaviors", "metaprogramming") => MEITNERIUM,
        ("micro-behaviors", "network") => NITROGEN,
        ("micro-behaviors", "os") => OSMIUM,
        ("micro-behaviors", "process") => POLONIUM,
        ("micro-behaviors", "revision-control") => ROENTGENIUM,
        ("micro-behaviors", "time") => TITANIUM,
        ("micro-behaviors", "ui") => URANIUM,

        ("metadata", "arch") => ARGON,
        ("metadata", "archive") => NEON,
        ("metadata", "binary") => BISMUTH,
        ("metadata", "build") => BERKELIUM,
        ("metadata", "document") => PALLADIUM,
        ("metadata", "hardening") => HELIUM,
        ("metadata", "image") => IRIDIUM,
        ("metadata", "import") => INDIUM,
        ("metadata", "installer") => TENNESSINE,
        ("metadata", "lang") => PLATINUM,
        ("metadata", "package") => PROTACTINIUM,
        ("metadata", "permission") => PROMETHIUM,
        ("metadata", "registry") => RHENIUM,
        ("metadata", "signature") => SILICON,
        ("metadata", "vendor") => VANADIUM,

        ("well-known", "app") => AMERICIUM,
        ("well-known", "cheats") => CESIUM,
        ("well-known", "dual-use") => LUTETIUM,
        ("well-known", "game") => GALLIUM,
        ("well-known", "lib") => LITHIUM,
        ("well-known", "malware") => MOSCOVIUM,
        ("well-known", "tool") => TELLURIUM,
        ("well-known", "unwanted") => NEODYMIUM,

        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_is_keyed_by_parent() {
        assert_eq!(
            category_to_element("objectives", "lateral-movement"),
            Some(LANTHANUM)
        );
        assert_eq!(category_to_element("micro-behaviors", "fs"), Some(FLUORINE));
        assert_eq!(
            category_to_element("micro-behaviors", "network"),
            Some(NITROGEN)
        );
        // A name is only an element under the parent it belongs to.
        assert_eq!(category_to_element("objectives", "network"), None);
        assert_eq!(category_to_element("metadata", "nonexistent"), None);
    }

    #[test]
    fn retired_names_have_no_element() {
        assert_eq!(category_to_element("metadata", "signed"), None);
        assert_eq!(category_to_element("metadata", "library"), None);
        assert_eq!(category_to_element("well-known", "tools"), None);
        assert_eq!(category_to_element("micro-behaviors", "host"), None);
    }

    /// Distinct subcategories under one parent must not share a symbol, or the
    /// formula could not tell them apart.
    #[test]
    fn symbols_are_unique_per_parent() {
        const DIRS: [(&str, &[&str]); 4] = [
            (
                "objectives",
                &[
                    "anti-analysis",
                    "anti-static",
                    "collection",
                    "command-and-control",
                    "credential-access",
                    "discovery",
                    "evasion",
                    "execution",
                    "exfiltration",
                    "impact",
                    "lateral-movement",
                    "persistence",
                    "privilege-escalation",
                    "supply-chain",
                ],
            ),
            (
                "micro-behaviors",
                &[
                    "browser-extension",
                    "communications",
                    "crypto",
                    "data",
                    "dylib",
                    "fs",
                    "hardware",
                    "mem",
                    "metaprogramming",
                    "network",
                    "os",
                    "process",
                    "revision-control",
                    "time",
                    "ui",
                ],
            ),
            (
                "metadata",
                &[
                    "arch",
                    "archive",
                    "binary",
                    "build",
                    "document",
                    "hardening",
                    "image",
                    "import",
                    "installer",
                    "lang",
                    "package",
                    "permission",
                    "registry",
                    "signature",
                    "vendor",
                ],
            ),
            (
                "well-known",
                &[
                    "app", "cheats", "dual-use", "game", "lib", "malware", "tool", "unwanted",
                ],
            ),
        ];
        for (top, subs) in DIRS {
            let mut seen = std::collections::HashSet::new();
            for sub in subs {
                let el = category_to_element(top, sub);
                assert!(el.is_some(), "{top}/{sub} has no element");
                let sym = el.map(|e| e.symbol);
                assert!(seen.insert(sym), "{top}/{sub} reuses {sym:?}");
            }
        }
    }
}
