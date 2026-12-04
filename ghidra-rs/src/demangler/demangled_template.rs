//! Port of `ghidra.app.util.demangler.DemangledTemplate`.

use crate::demangler::demangled_data_type::DemangledDataType;

/// The template argument list of a demangled name or type: `<int,char>`.
///
/// Mirrors `DemangledTemplate`.
#[derive(Debug, Default)]
pub struct DemangledTemplate {
    parameters: Vec<DemangledDataType>,
}

impl DemangledTemplate {
    /// An empty argument list. Mirrors `DemangledTemplate()`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a template argument. Mirrors `addParameter(DemangledDataType)`.
    pub fn add_parameter(&mut self, parameter: DemangledDataType) {
        self.parameters.push(parameter);
    }

    /// The template arguments. Mirrors `getParameters()` (a view here, not a copy).
    pub fn get_parameters(&self) -> &[DemangledDataType] {
        &self.parameters
    }

    /// Renders the template argument list, e.g. `<int,char>`.
    ///
    /// Mirrors `toTemplate()`.
    pub fn to_template(&self) -> String {
        let mut buffer = String::from("<");
        for (i, parameter) in self.parameters.iter().enumerate() {
            buffer.push_str(&parameter.get_signature());
            if i + 1 < self.parameters.len() {
                buffer.push(',');
            }
        }
        buffer.push('>');
        buffer
    }
}

impl std::fmt::Display for DemangledTemplate {
    /// Mirrors `toString()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_template())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int() -> DemangledDataType {
        DemangledDataType::new("m", "o", "int")
    }

    #[test]
    fn a_template_renders_its_arguments_comma_separated_without_spaces() {
        let mut template = DemangledTemplate::new();
        assert_eq!(template.to_template(), "<>");
        template.add_parameter(int());
        template.add_parameter(DemangledDataType::new("m", "o", "char"));
        assert_eq!(template.to_template(), "<int,char>");
        assert_eq!(template.to_string(), "<int,char>");
        assert_eq!(template.get_parameters().len(), 2);
    }

    #[test]
    fn template_arguments_render_their_full_signature() {
        let mut pointer = int();
        pointer.increment_pointer_levels();
        pointer.set_const();
        let mut template = DemangledTemplate::new();
        template.add_parameter(pointer);
        assert_eq!(template.to_template(), "<int const *>");
    }
}
