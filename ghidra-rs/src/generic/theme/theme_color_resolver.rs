//! Toolkit-neutral answer to "which RGB value does theme color id X resolve to?".
//!
//! The color counterpart of [`ThemeIconResolver`](super::theme_icon_resolver::ThemeIconResolver):
//! loads a set of `*.theme.properties` files the way Java's `PropertyFileThemeDefaults` does (each
//! file's sections merged in order, later files winning), selects the light or dark values the
//! way a theme does (defaults, then dark defaults on top for a dark theme), follows color
//! references (`color.fg.decompiler.keyword = color.palette.blue`), and reads the color text of
//! the end of the chain with [`web_colors`].

use std::io;
use std::path::{Path, PathBuf};

use super::g_theme_value_map::GThemeValueMap;
use super::icon_resource_locator::discover_theme_property_files;
use super::theme_icon_resolver::ThemeVariant;
use super::theme_property_file_reader::ThemePropertyFileReader;
use crate::util::awt::color::Color;
use crate::util::web_colors;

/// Theme color values loaded from property files.
#[derive(Debug, Clone)]
pub struct ThemeColorResolver {
    values: GThemeValueMap,
    errors: Vec<String>,
}

impl ThemeColorResolver {
    /// Reads `theme_files` in order (later files win) and keeps the values of `variant`.
    ///
    /// Problems in the files are collected in [`errors`](Self::errors): parse errors, and every
    /// color whose reference chain breaks or loops (`checkForUnresolvedReferences`). An
    /// unreadable file is an I/O error.
    pub fn load(theme_files: &[PathBuf], variant: ThemeVariant) -> io::Result<Self> {
        let mut defaults = GThemeValueMap::new();
        let mut dark_defaults = GThemeValueMap::new();
        let mut errors = Vec::new();
        for file in theme_files {
            let reader = ThemePropertyFileReader::from_path(file)?;
            defaults.load(reader.default_values());
            dark_defaults.load(reader.dark_default_values());
            errors.extend_from_slice(reader.errors());
        }
        if variant == ThemeVariant::Dark {
            defaults.load(&dark_defaults);
        }
        // only the colors: icons and fonts have their own look-and-feel references
        errors.extend(
            defaults
                .colors()
                .filter_map(|c| c.get(&defaults).err())
                .filter(|e| !e.unresolved_id.starts_with("laf.color."))
                .map(|e| e.to_string()),
        );
        Ok(Self { values: defaults, errors })
    }

    /// Discovers every `data/*.theme.properties` file under `root` (a Ghidra tree) and loads them.
    pub fn from_ghidra_root(root: &Path, variant: ThemeVariant) -> io::Result<Self> {
        Self::load(&discover_theme_property_files(root), variant)
    }

    /// The merged theme values.
    pub fn values(&self) -> &GThemeValueMap {
        &self.values
    }

    /// Problems found while loading: parse errors and color references that do not resolve.
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// The color `id` resolves to, following references, with its alpha. `None` when `id` is not
    /// a color of the theme, its references do not resolve (or loop), or its text is not a color.
    pub fn resolve_color(&self, id: &str) -> Option<Color> {
        let text = self.values.get_color(id)?.get(&self.values).ok()?;
        web_colors::get_color(text)
    }

    /// The `(red, green, blue)` of color `id`, as [`resolve_color`](Self::resolve_color) with the
    /// alpha dropped.
    pub fn resolve(&self, id: &str) -> Option<(u8, u8, u8)> {
        let color = self.resolve_color(id)?;
        Some((color.red(), color.green(), color.blue()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let path = dir.join(name).join("data").join(format!("{name}.theme.properties"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn references_resolve_and_the_dark_variant_overlays_the_dark_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let palette = write(
            dir.path(),
            "palette",
            "[Defaults]\ncolor.palette.blue = blue\ncolor.palette.red = #ff0000\n[Dark Defaults]\ncolor.palette.blue = lightskyblue\n",
        );
        let app = write(
            dir.path(),
            "app",
            "[Defaults]\ncolor.fg.keyword = color.palette.blue\ncolor.fg.alias = color.fg.keyword\ncolor.fg.error = color.palette.red\ncolor.fg.rgb = rgb(1, 2, 3)\n",
        );
        let files = [palette, app];
        let light = ThemeColorResolver::load(&files, ThemeVariant::Light).unwrap();
        assert!(light.errors().is_empty(), "{:?}", light.errors());
        assert_eq!(light.resolve("color.fg.keyword"), Some((0, 0, 255)));
        assert_eq!(light.resolve("color.fg.alias"), Some((0, 0, 255)), "a chain of two references");
        assert_eq!(light.resolve("color.fg.error"), Some((255, 0, 0)));
        assert_eq!(light.resolve("color.fg.rgb"), Some((1, 2, 3)));
        let dark = ThemeColorResolver::load(&files, ThemeVariant::Dark).unwrap();
        assert_eq!(dark.resolve("color.fg.keyword"), Some((0x87, 0xCE, 0xFA)));
        assert_eq!(dark.resolve("color.fg.error"), Some((255, 0, 0)), "not overridden in the dark defaults");
    }

    #[test]
    fn an_unknown_id_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let file = write(dir.path(), "x", "[Defaults]\ncolor.a = red\n");
        let r = ThemeColorResolver::load(&[file], ThemeVariant::Light).unwrap();
        assert_eq!(r.resolve("color.nope"), None);
        assert_eq!(r.resolve("color.a"), Some((255, 0, 0)));
    }

    #[test]
    fn a_reference_loop_is_none_and_recorded_not_a_hang() {
        let dir = tempfile::tempdir().unwrap();
        let file = write(dir.path(), "x", "[Defaults]\ncolor.a = color.b\ncolor.b = color.a\ncolor.ok = green\n");
        let r = ThemeColorResolver::load(&[file], ThemeVariant::Light).unwrap();
        assert_eq!(r.resolve("color.a"), None);
        assert_eq!(r.resolve("color.b"), None);
        assert_eq!(r.resolve("color.ok"), Some((0, 128, 0)), "the loop leaves the other colors alone");
        assert!(r.errors().iter().any(|e| e.contains("reference loop")), "{:?}", r.errors());
    }

    #[test]
    fn a_broken_reference_is_none_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let file = write(dir.path(), "x", "[Defaults]\ncolor.a = color.missing\n");
        let r = ThemeColorResolver::load(&[file], ThemeVariant::Light).unwrap();
        assert_eq!(r.resolve("color.a"), None);
        assert!(r.errors().iter().any(|e| e.contains("color.missing")), "{:?}", r.errors());
    }

    #[test]
    fn a_value_that_is_not_a_color_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let file = write(dir.path(), "x", "[Defaults]\ncolor.a = chartreuse-ish\n");
        let r = ThemeColorResolver::load(&[file], ThemeVariant::Light).unwrap();
        assert_eq!(r.resolve("color.a"), None);
    }

    #[test]
    fn the_decompiler_syntax_colors_of_the_real_theme() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-ui-model/resources/ghidra-theme");
        if !root.is_dir() {
            eprintln!("skipping: {} not present", root.display());
            return;
        }
        let light = ThemeColorResolver::from_ghidra_root(&root, ThemeVariant::Light).unwrap();
        let dark = ThemeColorResolver::from_ghidra_root(&root, ThemeVariant::Dark).unwrap();
        let palette_blue = light.resolve("color.palette.blue").expect("the palette has blue");
        assert_eq!(light.resolve("color.fg.decompiler.keyword"), Some(palette_blue));
        assert_eq!(palette_blue, (0, 0, 255), "the light palette's blue is web blue");
        let dark_blue = dark.resolve("color.palette.blue").expect("the dark palette has blue");
        assert_eq!(dark.resolve("color.fg.decompiler.keyword"), Some(dark_blue));
        assert_ne!(dark_blue, palette_blue, "the dark variant gives that palette entry's dark value");
        for id in [
            "color.fg.decompiler.keyword",
            "color.fg.decompiler.comment",
            "color.fg.decompiler.type",
            "color.fg.decompiler.variable",
            "color.fg.decompiler.constant",
            "color.fg.decompiler.parameter",
            "color.fg.decompiler.global",
            "color.fg.decompiler.special",
            "color.fg.decompiler.error",
            "color.fg.decompiler.external.function",
        ] {
            assert!(light.resolve(id).is_some(), "{id} (light)");
            assert!(dark.resolve(id).is_some(), "{id} (dark)");
        }
        // the default foreground and the background are the look and feel's (`[color]system.color.fg.view`),
        // which no theme file defines: the caller falls back on its toolkit's palette
        for id in ["color.fg.decompiler", "color.bg.decompiler"] {
            assert_eq!(light.resolve(id), None, "{id}");
            assert!(light.values().get_color(id).is_some(), "{id} is a theme color all the same");
        }
    }
}
