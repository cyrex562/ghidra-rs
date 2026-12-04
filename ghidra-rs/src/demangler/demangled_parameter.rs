//! Port of `ghidra.app.util.demangler.DemangledParameter`.

use crate::demangler::demangled_data_type::DemangledDataType;

/// A demangled function parameter: its data type and an optional label.
///
/// Mirrors `DemangledParameter`.
#[derive(Debug)]
pub struct DemangledParameter {
    ty: DemangledDataType,
    label: Option<String>,
}

impl DemangledParameter {
    /// Creates a parameter of `ty` with no label. Mirrors `DemangledParameter(DemangledDataType)`.
    pub fn new(ty: DemangledDataType) -> Self {
        DemangledParameter { ty, label: None }
    }

    /// The parameter's type. Mirrors `getType()`.
    pub fn get_type(&self) -> &DemangledDataType {
        &self.ty
    }

    /// The parameter's type, for update.
    pub fn get_type_mut(&mut self) -> &mut DemangledDataType {
        &mut self.ty
    }

    /// Takes the parameter's type (Java hands the same object to the template that lists it).
    pub fn into_type(self) -> DemangledDataType {
        self.ty
    }

    /// The parameter's label, if any. Mirrors `getLabel()`.
    pub fn get_label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Sets the parameter's label (`None` for no label). Mirrors `setLabel(String)`.
    pub fn set_label(&mut self, label: Option<String>) {
        self.label = label;
    }
}

impl std::fmt::Display for DemangledParameter {
    /// Mirrors `toString()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.ty)?;
        if let Some(label) = &self.label {
            write!(f, " {label}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parameter_prints_its_type_and_label() {
        let mut p = DemangledParameter::new(DemangledDataType::new("m", "o", "int"));
        assert_eq!(p.to_string(), "int");
        assert!(p.get_label().is_none());
        p.set_label(Some("count".to_string()));
        assert_eq!(p.to_string(), "int count");
        assert_eq!(p.get_type().get_signature(), "int");
    }
}
