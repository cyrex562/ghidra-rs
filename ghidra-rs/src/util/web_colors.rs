//! Port of `ghidra.util.WebColors`: the web color names and the text forms of a color.
//!
//! Java's `WebColors` is an abstract class that is only statics (the named colors, and the
//! functions that read and write the text forms of a color), so it is a module here and has no
//! type of that name. The Java color maps are filled by `registerColor` as the constants are
//! created; here [`NAMED_COLORS`] lists them in that order and the lookup tables are built from it
//! the same way (a name is found by its lower-case form, and a color's name is the last one
//! registered with its RGB value, so `Cyan` and not `Aqua`).

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::util::awt::color::Color;

/// `WebColors.BLACK`: `Black`, `#000000`.
pub const BLACK: Color = Color::from_rgb_int(0x000000);
/// `WebColors.NAVY`: `Navy`, `#000080`.
pub const NAVY: Color = Color::from_rgb_int(0x000080);
/// `WebColors.DARK_BLUE`: `DarkBlue`, `#00008b`.
pub const DARK_BLUE: Color = Color::from_rgb_int(0x00008B);
/// `WebColors.MEDIUM_BLUE`: `MediumBlue`, `#0000cd`.
pub const MEDIUM_BLUE: Color = Color::from_rgb_int(0x0000CD);
/// `WebColors.BLUE`: `Blue`, `#0000ff`.
pub const BLUE: Color = Color::from_rgb_int(0x0000FF);
/// `WebColors.DARK_GREEN`: `DarkGreen`, `#006400`.
pub const DARK_GREEN: Color = Color::from_rgb_int(0x006400);
/// `WebColors.GREEN`: `Green`, `#008000`.
pub const GREEN: Color = Color::from_rgb_int(0x008000);
/// `WebColors.TEAL`: `Teal`, `#008080`.
pub const TEAL: Color = Color::from_rgb_int(0x008080);
/// `WebColors.DARK_CYAN`: `DarkCyan`, `#008b8b`.
pub const DARK_CYAN: Color = Color::from_rgb_int(0x008B8B);
/// `WebColors.DEEP_SKY_BLUE`: `DeepSkyBlue`, `#00bfff`.
pub const DEEP_SKY_BLUE: Color = Color::from_rgb_int(0x00BFFF);
/// `WebColors.DARK_TURQUOSE`: `DarkTurquoise`, `#00ced1`.
pub const DARK_TURQUOSE: Color = Color::from_rgb_int(0x00CED1);
/// `WebColors.LIME`: `Lime`, `#00ff00`.
pub const LIME: Color = Color::from_rgb_int(0x00FF00);
/// `WebColors.SPRING_GREEN`: `SpringGreen`, `#00ff7f`.
pub const SPRING_GREEN: Color = Color::from_rgb_int(0x00FF7F);
/// `WebColors.AQUA`: `Aqua`, `#00ffff`.
pub const AQUA: Color = Color::from_rgb_int(0x00FFFF);
/// `WebColors.CYAN`: `Cyan`, `#00ffff`.
pub const CYAN: Color = Color::from_rgb_int(0x00FFFF);
/// `WebColors.MIDNIGHT_BLUE`: `MidnightBlue`, `#191970`.
pub const MIDNIGHT_BLUE: Color = Color::from_rgb_int(0x191970);
/// `WebColors.DOGER_BLUE`: `DodgerBlue`, `#1e90ff`.
pub const DOGER_BLUE: Color = Color::from_rgb_int(0x1E90FF);
/// `WebColors.LIGHT_SEA_GREEN`: `LightSeaGreen`, `#20b2aa`.
pub const LIGHT_SEA_GREEN: Color = Color::from_rgb_int(0x20B2AA);
/// `WebColors.FOREST_GREEN`: `ForestGreen`, `#228b22`.
pub const FOREST_GREEN: Color = Color::from_rgb_int(0x228B22);
/// `WebColors.SEA_GREEN`: `SeaGreen`, `#2e8b57`.
pub const SEA_GREEN: Color = Color::from_rgb_int(0x2E8B57);
/// `WebColors.DARK_SLATE_GRAY`: `DarkSlateGray`, `#2f4f4f`.
pub const DARK_SLATE_GRAY: Color = Color::from_rgb_int(0x2F4F4F);
/// `WebColors.LIME_GREEN`: `LimeGreen`, `#32cd32`.
pub const LIME_GREEN: Color = Color::from_rgb_int(0x32CD32);
/// `WebColors.TURQUOISE`: `Turquoise`, `#40e0d0`.
pub const TURQUOISE: Color = Color::from_rgb_int(0x40E0D0);
/// `WebColors.ROYAL_BLUE`: `RoyalBlue`, `#4169e1`.
pub const ROYAL_BLUE: Color = Color::from_rgb_int(0x4169E1);
/// `WebColors.STEEL_BLUE`: `SteelBlue`, `#4682b4`.
pub const STEEL_BLUE: Color = Color::from_rgb_int(0x4682B4);
/// `WebColors.DARK_SLATE_BLUE`: `DarkSlateBlue`, `#483d8b`.
pub const DARK_SLATE_BLUE: Color = Color::from_rgb_int(0x483D8B);
/// `WebColors.INDIGO`: `Indigo`, `#4b0082`.
pub const INDIGO: Color = Color::from_rgb_int(0x4B0082);
/// `WebColors.CADET_BLUE`: `CadetBlue`, `#5f9ea0`.
pub const CADET_BLUE: Color = Color::from_rgb_int(0x5F9EA0);
/// `WebColors.REBECCA_PURPLE`: `RebeccaPurple`, `#663399`.
pub const REBECCA_PURPLE: Color = Color::from_rgb_int(0x663399);
/// `WebColors.DIM_GRAY`: `DimGray`, `#696969`.
pub const DIM_GRAY: Color = Color::from_rgb_int(0x696969);
/// `WebColors.SLATE_BLUE`: `SlateBlue`, `#6a5acd`.
pub const SLATE_BLUE: Color = Color::from_rgb_int(0x6A5ACD);
/// `WebColors.OLIVE_DRAB`: `OliveDrab`, `#6b8e23`.
pub const OLIVE_DRAB: Color = Color::from_rgb_int(0x6B8E23);
/// `WebColors.SLATE_GRAY`: `SlateGray`, `#708090`.
pub const SLATE_GRAY: Color = Color::from_rgb_int(0x708090);
/// `WebColors.LAWN_GREEN`: `LawnGreen`, `#7cfc00`.
pub const LAWN_GREEN: Color = Color::from_rgb_int(0x7CFC00);
/// `WebColors.CHARTREUSE`: `Chartreuse`, `#7fff00`.
pub const CHARTREUSE: Color = Color::from_rgb_int(0x7FFF00);
/// `WebColors.AQUAMARINE`: `Aquamarine`, `#7fffd4`.
pub const AQUAMARINE: Color = Color::from_rgb_int(0x7FFFD4);
/// `WebColors.MAROON`: `Maroon`, `#800000`.
pub const MAROON: Color = Color::from_rgb_int(0x800000);
/// `WebColors.PURPLE`: `Purple`, `#800080`.
pub const PURPLE: Color = Color::from_rgb_int(0x800080);
/// `WebColors.OLIVE`: `Olive`, `#808000`.
pub const OLIVE: Color = Color::from_rgb_int(0x808000);
/// `WebColors.GRAY`: `Gray`, `#808080`.
pub const GRAY: Color = Color::from_rgb_int(0x808080);
/// `WebColors.SYY_BLUE`: `SkyBlue`, `#87ceeb`.
pub const SYY_BLUE: Color = Color::from_rgb_int(0x87CEEB);
/// `WebColors.LIGHT_SKY_BLUE`: `LightSkyBlue`, `#87cefa`.
pub const LIGHT_SKY_BLUE: Color = Color::from_rgb_int(0x87CEFA);
/// `WebColors.BLUE_VIOLET`: `BlueViolet`, `#8a2be2`.
pub const BLUE_VIOLET: Color = Color::from_rgb_int(0x8A2BE2);
/// `WebColors.DARK_RED`: `DarkRed`, `#8b0000`.
pub const DARK_RED: Color = Color::from_rgb_int(0x8B0000);
/// `WebColors.DARK_MAGENTA`: `DarkMagenta`, `#8b008b`.
pub const DARK_MAGENTA: Color = Color::from_rgb_int(0x8B008B);
/// `WebColors.SADDLE_BROWN`: `SaddleBrown`, `#8b4513`.
pub const SADDLE_BROWN: Color = Color::from_rgb_int(0x8B4513);
/// `WebColors.DARK_SEA_GREEN`: `DarkSeaGreen`, `#8fbc8f`.
pub const DARK_SEA_GREEN: Color = Color::from_rgb_int(0x8FBC8F);
/// `WebColors.LIGHT_GREEN`: `LightGreen`, `#90ee90`.
pub const LIGHT_GREEN: Color = Color::from_rgb_int(0x90EE90);
/// `WebColors.MEDIUM_PURPLE`: `MediumPurple`, `#9370db`.
pub const MEDIUM_PURPLE: Color = Color::from_rgb_int(0x9370DB);
/// `WebColors.DARK_VIOLET`: `DarkViolet`, `#9400d3`.
pub const DARK_VIOLET: Color = Color::from_rgb_int(0x9400D3);
/// `WebColors.PALE_GREEN`: `PaleGreen`, `#98fb98`.
pub const PALE_GREEN: Color = Color::from_rgb_int(0x98FB98);
/// `WebColors.DARK_ORCHID`: `DarkOrchid`, `#9932cc`.
pub const DARK_ORCHID: Color = Color::from_rgb_int(0x9932CC);
/// `WebColors.YELLOW_GREEN`: `YellowGreen`, `#9acd32`.
pub const YELLOW_GREEN: Color = Color::from_rgb_int(0x9ACD32);
/// `WebColors.SIENNA`: `Sienna`, `#a0522d`.
pub const SIENNA: Color = Color::from_rgb_int(0xA0522D);
/// `WebColors.BROWN`: `Brown`, `#a52a2a`.
pub const BROWN: Color = Color::from_rgb_int(0xA52A2A);
/// `WebColors.DARK_GRAY`: `DarkGray`, `#a9a9a9`.
pub const DARK_GRAY: Color = Color::from_rgb_int(0xA9A9A9);
/// `WebColors.LIGHT_BLUE`: `LightBlue`, `#add8e6`.
pub const LIGHT_BLUE: Color = Color::from_rgb_int(0xADD8E6);
/// `WebColors.GREEN_YELLOW`: `GreenYellow`, `#adff2f`.
pub const GREEN_YELLOW: Color = Color::from_rgb_int(0xADFF2F);
/// `WebColors.PALE_TURQUOISE`: `PaleTurquoise`, `#afeeee`.
pub const PALE_TURQUOISE: Color = Color::from_rgb_int(0xAFEEEE);
/// `WebColors.POWDER_BLUE`: `PowderBlue`, `#b0e0e6`.
pub const POWDER_BLUE: Color = Color::from_rgb_int(0xB0E0E6);
/// `WebColors.FIRE_BRICK`: `FireBrick`, `#b22222`.
pub const FIRE_BRICK: Color = Color::from_rgb_int(0xB22222);
/// `WebColors.DARK_GOLDENROD`: `DarkGoldenRod`, `#b8860b`.
pub const DARK_GOLDENROD: Color = Color::from_rgb_int(0xB8860B);
/// `WebColors.MEDIUM_ORCHID`: `MediumOrchid`, `#ba55d3`.
pub const MEDIUM_ORCHID: Color = Color::from_rgb_int(0xBA55D3);
/// `WebColors.ROSY_BROWN`: `RosyBrown`, `#bc8f8f`.
pub const ROSY_BROWN: Color = Color::from_rgb_int(0xBC8F8F);
/// `WebColors.DARK_KHAKI`: `DarkKhaki`, `#bdb76b`.
pub const DARK_KHAKI: Color = Color::from_rgb_int(0xBDB76B);
/// `WebColors.SILVER`: `Silver`, `#c0c0c0`.
pub const SILVER: Color = Color::from_rgb_int(0xC0C0C0);
/// `WebColors.INDIAN_RED`: `IndianRed`, `#cd5c5c`.
pub const INDIAN_RED: Color = Color::from_rgb_int(0xCD5C5C);
/// `WebColors.PERU`: `Peru`, `#cd853f`.
pub const PERU: Color = Color::from_rgb_int(0xCD853F);
/// `WebColors.CHOCOLATE`: `Chocolate`, `#d2691e`.
pub const CHOCOLATE: Color = Color::from_rgb_int(0xD2691E);
/// `WebColors.TAN`: `Tan`, `#d2b48c`.
pub const TAN: Color = Color::from_rgb_int(0xD2B48C);
/// `WebColors.LIGHT_GRAY`: `LightGray`, `#d3d3d3`.
pub const LIGHT_GRAY: Color = Color::from_rgb_int(0xD3D3D3);
/// `WebColors.THISTLE`: `Thistle`, `#d8bfd8`.
pub const THISTLE: Color = Color::from_rgb_int(0xD8BFD8);
/// `WebColors.ORCHID`: `Orchid`, `#da70d6`.
pub const ORCHID: Color = Color::from_rgb_int(0xDA70D6);
/// `WebColors.GOLDEN_ROD`: `GoldenRod`, `#daa520`.
pub const GOLDEN_ROD: Color = Color::from_rgb_int(0xDAA520);
/// `WebColors.PALE_VIOLET_RED`: `PaleVioletRed`, `#db7093`.
pub const PALE_VIOLET_RED: Color = Color::from_rgb_int(0xDB7093);
/// `WebColors.CRIMSON`: `Crimson`, `#dc143c`.
pub const CRIMSON: Color = Color::from_rgb_int(0xDC143C);
/// `WebColors.GAINSBORO`: `Gainsboro`, `#dcdcdc`.
pub const GAINSBORO: Color = Color::from_rgb_int(0xDCDCDC);
/// `WebColors.PLUM`: `Plum`, `#dda0dd`.
pub const PLUM: Color = Color::from_rgb_int(0xDDA0DD);
/// `WebColors.BURLYWOOD`: `BurlyWood`, `#deb887`.
pub const BURLYWOOD: Color = Color::from_rgb_int(0xDEB887);
/// `WebColors.LIGHT_CYAN`: `LightCyan`, `#e0ffff`.
pub const LIGHT_CYAN: Color = Color::from_rgb_int(0xE0FFFF);
/// `WebColors.LAVENDER`: `Lavender`, `#e6e6fa`.
pub const LAVENDER: Color = Color::from_rgb_int(0xE6E6FA);
/// `WebColors.DARK_SALMON`: `DarkSalmon`, `#e9967a`.
pub const DARK_SALMON: Color = Color::from_rgb_int(0xE9967A);
/// `WebColors.VIOLET`: `Violet`, `#ee82ee`.
pub const VIOLET: Color = Color::from_rgb_int(0xEE82EE);
/// `WebColors.PALE_GOLDENROD`: `PaleGoldenRod`, `#eee8aa`.
pub const PALE_GOLDENROD: Color = Color::from_rgb_int(0xEEE8AA);
/// `WebColors.LIGHT_CORAL`: `LightCoral`, `#f08080`.
pub const LIGHT_CORAL: Color = Color::from_rgb_int(0xF08080);
/// `WebColors.KHAKE`: `Khaki`, `#f0e68c`.
pub const KHAKE: Color = Color::from_rgb_int(0xF0E68C);
/// `WebColors.ALICE_BLUE`: `AliceBlue`, `#f0f8ff`.
pub const ALICE_BLUE: Color = Color::from_rgb_int(0xF0F8FF);
/// `WebColors.HONEY_DEW`: `HoneyDew`, `#f0fff0`.
pub const HONEY_DEW: Color = Color::from_rgb_int(0xF0FFF0);
/// `WebColors.AZURE`: `Azure`, `#f0ffff`.
pub const AZURE: Color = Color::from_rgb_int(0xF0FFFF);
/// `WebColors.SANDY_BROWN`: `SandyBrown`, `#f4a460`.
pub const SANDY_BROWN: Color = Color::from_rgb_int(0xF4A460);
/// `WebColors.WHEAT`: `Wheat`, `#f5deb3`.
pub const WHEAT: Color = Color::from_rgb_int(0xF5DEB3);
/// `WebColors.BEIGE`: `Beige`, `#f5f5dc`.
pub const BEIGE: Color = Color::from_rgb_int(0xF5F5DC);
/// `WebColors.WHITE_SMOKE`: `WhiteSmoke`, `#f5f5f5`.
pub const WHITE_SMOKE: Color = Color::from_rgb_int(0xF5F5F5);
/// `WebColors.MINT_CREAM`: `MintCream`, `#f5fffa`.
pub const MINT_CREAM: Color = Color::from_rgb_int(0xF5FFFA);
/// `WebColors.GHOST_WHITE`: `GhostWhite`, `#f8f8ff`.
pub const GHOST_WHITE: Color = Color::from_rgb_int(0xF8F8FF);
/// `WebColors.SALMON`: `Salmon`, `#fa8072`.
pub const SALMON: Color = Color::from_rgb_int(0xFA8072);
/// `WebColors.ANTIQUE_WHITE`: `AntiqueWhite`, `#faebd7`.
pub const ANTIQUE_WHITE: Color = Color::from_rgb_int(0xFAEBD7);
/// `WebColors.LINEN`: `Linen`, `#faf0e6`.
pub const LINEN: Color = Color::from_rgb_int(0xFAF0E6);
/// `WebColors.OLDLACE`: `OldLace`, `#fdf5e6`.
pub const OLDLACE: Color = Color::from_rgb_int(0xFDF5E6);
/// `WebColors.RED`: `Red`, `#ff0000`.
pub const RED: Color = Color::from_rgb_int(0xFF0000);
/// `WebColors.FUCHSIA`: `Fuchsia`, `#ff00ff`.
pub const FUCHSIA: Color = Color::from_rgb_int(0xFF00FF);
/// `WebColors.MAGENTA`: `Magenta`, `#ff00ff`.
pub const MAGENTA: Color = Color::from_rgb_int(0xFF00FF);
/// `WebColors.DEEP_PINK`: `DeepPink`, `#ff1493`.
pub const DEEP_PINK: Color = Color::from_rgb_int(0xFF1493);
/// `WebColors.ORANGE_RED`: `OrangeRed`, `#ff4500`.
pub const ORANGE_RED: Color = Color::from_rgb_int(0xFF4500);
/// `WebColors.TOMATO`: `Tomato`, `#ff6347`.
pub const TOMATO: Color = Color::from_rgb_int(0xFF6347);
/// `WebColors.HOT_PINK`: `HotPink`, `#ff69b4`.
pub const HOT_PINK: Color = Color::from_rgb_int(0xFF69B4);
/// `WebColors.CORAL`: `Coral`, `#ff7f50`.
pub const CORAL: Color = Color::from_rgb_int(0xFF7F50);
/// `WebColors.DARK_ORANGE`: `DarkOrange`, `#ff8c00`.
pub const DARK_ORANGE: Color = Color::from_rgb_int(0xFF8C00);
/// `WebColors.LIGHT_SALMON`: `LightSalmon`, `#ffa07a`.
pub const LIGHT_SALMON: Color = Color::from_rgb_int(0xFFA07A);
/// `WebColors.ORANGE`: `Orange`, `#ffa500`.
pub const ORANGE: Color = Color::from_rgb_int(0xFFA500);
/// `WebColors.LIGHT_PINK`: `LightPink`, `#ffb6c1`.
pub const LIGHT_PINK: Color = Color::from_rgb_int(0xFFB6C1);
/// `WebColors.PINK`: `Pink`, `#ffc0cb`.
pub const PINK: Color = Color::from_rgb_int(0xFFC0CB);
/// `WebColors.GOLD`: `Gold`, `#ffd700`.
pub const GOLD: Color = Color::from_rgb_int(0xFFD700);
/// `WebColors.PEACH_PUFF`: `PeachPuff`, `#ffdab9`.
pub const PEACH_PUFF: Color = Color::from_rgb_int(0xFFDAB9);
/// `WebColors.NAVAJO_WHITE`: `NavajoWhite`, `#ffdead`.
pub const NAVAJO_WHITE: Color = Color::from_rgb_int(0xFFDEAD);
/// `WebColors.MOCCASIN`: `Moccasin`, `#ffe4b5`.
pub const MOCCASIN: Color = Color::from_rgb_int(0xFFE4B5);
/// `WebColors.BISQUE`: `Bisque`, `#ffe4c4`.
pub const BISQUE: Color = Color::from_rgb_int(0xFFE4C4);
/// `WebColors.MISTY_ROSE`: `MistyRose`, `#ffe4e1`.
pub const MISTY_ROSE: Color = Color::from_rgb_int(0xFFE4E1);
/// `WebColors.BLANCHED_ALMOND`: `BlanchedAlmond`, `#ffebcd`.
pub const BLANCHED_ALMOND: Color = Color::from_rgb_int(0xFFEBCD);
/// `WebColors.PAPAYA_WHIP`: `PapayaWhip`, `#ffefd5`.
pub const PAPAYA_WHIP: Color = Color::from_rgb_int(0xFFEFD5);
/// `WebColors.LAVENDER_BLUSH`: `LavenderBlush`, `#fff0f5`.
pub const LAVENDER_BLUSH: Color = Color::from_rgb_int(0xFFF0F5);
/// `WebColors.SEASHELL`: `SeaShell`, `#fff5ee`.
pub const SEASHELL: Color = Color::from_rgb_int(0xFFF5EE);
/// `WebColors.CORNSILK`: `Cornsilk`, `#fff8dc`.
pub const CORNSILK: Color = Color::from_rgb_int(0xFFF8DC);
/// `WebColors.LEMON_CHIFFON`: `LemonChiffon`, `#fffacd`.
pub const LEMON_CHIFFON: Color = Color::from_rgb_int(0xFFFACD);
/// `WebColors.FLORAL_WHITE`: `FloralWhite`, `#fffaf0`.
pub const FLORAL_WHITE: Color = Color::from_rgb_int(0xFFFAF0);
/// `WebColors.SNOW`: `Snow`, `#fffafa`.
pub const SNOW: Color = Color::from_rgb_int(0xFFFAFA);
/// `WebColors.YELLOW`: `Yellow`, `#ffff00`.
pub const YELLOW: Color = Color::from_rgb_int(0xFFFF00);
/// `WebColors.LIGHT_YELLOW`: `LightYellow`, `#ffffe0`.
pub const LIGHT_YELLOW: Color = Color::from_rgb_int(0xFFFFE0);
/// `WebColors.IVORY`: `Ivory`, `#fffff0`.
pub const IVORY: Color = Color::from_rgb_int(0xFFFFF0);
/// `WebColors.WHITE`: `White`, `#ffffff`.
pub const WHITE: Color = Color::from_rgb_int(0xFFFFFF);
/// `WebColors.MEDIUM_SPRING_GREEN`: `MediumSpringGreen`, `#00fa9a`.
pub const MEDIUM_SPRING_GREEN: Color = Color::from_rgb_int(0x00FA9A);
/// `WebColors.LIGHT_GOLDENROD`: `LightGoldenRodYellow`, `#fafad2`.
pub const LIGHT_GOLDENROD: Color = Color::from_rgb_int(0xFAFAD2);
/// `WebColors.MEDIUM_VIOLET_RED`: `MediumVioletRed`, `#c71585`.
pub const MEDIUM_VIOLET_RED: Color = Color::from_rgb_int(0xC71585);
/// `WebColors.LIGHT_STEEL_BLUE`: `LightSteelBlue`, `#b0c4de`.
pub const LIGHT_STEEL_BLUE: Color = Color::from_rgb_int(0xB0C4DE);
/// `WebColors.LIGHT_SLATE_GRAY`: `LightSlateGray`, `#778899`.
pub const LIGHT_SLATE_GRAY: Color = Color::from_rgb_int(0x778899);
/// `WebColors.MEDIUM_SLATE_BLUE`: `MediumSlateBlue`, `#7b68ee`.
pub const MEDIUM_SLATE_BLUE: Color = Color::from_rgb_int(0x7B68EE);
/// `WebColors.MEDIUM_SEA_GREEN`: `MediumSeaGreen`, `#3cb371`.
pub const MEDIUM_SEA_GREEN: Color = Color::from_rgb_int(0x3CB371);
/// `WebColors.MEDUM_AQUA_MARINE`: `MediumAquaMarine`, `#66cdaa`.
pub const MEDUM_AQUA_MARINE: Color = Color::from_rgb_int(0x66CDAA);
/// `WebColors.MEDIUM_TURQOISE`: `MediumTurquoise`, `#48d1cc`.
pub const MEDIUM_TURQOISE: Color = Color::from_rgb_int(0x48D1CC);
/// `WebColors.DARK_OLIVE_GREEN`: `DarkOliveGreen`, `#556b2f`.
pub const DARK_OLIVE_GREEN: Color = Color::from_rgb_int(0x556B2F);
/// `WebColors.CORNFLOWER_BLUE`: `CornflowerBlue`, `#6495ed`.
pub const CORNFLOWER_BLUE: Color = Color::from_rgb_int(0x6495ED);

/// Every named color in the order Java registers it (`registerColor`).
pub const NAMED_COLORS: [(&str, Color); 141] = [
    ("Black", BLACK),
    ("Navy", NAVY),
    ("DarkBlue", DARK_BLUE),
    ("MediumBlue", MEDIUM_BLUE),
    ("Blue", BLUE),
    ("DarkGreen", DARK_GREEN),
    ("Green", GREEN),
    ("Teal", TEAL),
    ("DarkCyan", DARK_CYAN),
    ("DeepSkyBlue", DEEP_SKY_BLUE),
    ("DarkTurquoise", DARK_TURQUOSE),
    ("Lime", LIME),
    ("SpringGreen", SPRING_GREEN),
    ("Aqua", AQUA),
    ("Cyan", CYAN),
    ("MidnightBlue", MIDNIGHT_BLUE),
    ("DodgerBlue", DOGER_BLUE),
    ("LightSeaGreen", LIGHT_SEA_GREEN),
    ("ForestGreen", FOREST_GREEN),
    ("SeaGreen", SEA_GREEN),
    ("DarkSlateGray", DARK_SLATE_GRAY),
    ("LimeGreen", LIME_GREEN),
    ("Turquoise", TURQUOISE),
    ("RoyalBlue", ROYAL_BLUE),
    ("SteelBlue", STEEL_BLUE),
    ("DarkSlateBlue", DARK_SLATE_BLUE),
    ("Indigo", INDIGO),
    ("CadetBlue", CADET_BLUE),
    ("RebeccaPurple", REBECCA_PURPLE),
    ("DimGray", DIM_GRAY),
    ("SlateBlue", SLATE_BLUE),
    ("OliveDrab", OLIVE_DRAB),
    ("SlateGray", SLATE_GRAY),
    ("LawnGreen", LAWN_GREEN),
    ("Chartreuse", CHARTREUSE),
    ("Aquamarine", AQUAMARINE),
    ("Maroon", MAROON),
    ("Purple", PURPLE),
    ("Olive", OLIVE),
    ("Gray", GRAY),
    ("SkyBlue", SYY_BLUE),
    ("LightSkyBlue", LIGHT_SKY_BLUE),
    ("BlueViolet", BLUE_VIOLET),
    ("DarkRed", DARK_RED),
    ("DarkMagenta", DARK_MAGENTA),
    ("SaddleBrown", SADDLE_BROWN),
    ("DarkSeaGreen", DARK_SEA_GREEN),
    ("LightGreen", LIGHT_GREEN),
    ("MediumPurple", MEDIUM_PURPLE),
    ("DarkViolet", DARK_VIOLET),
    ("PaleGreen", PALE_GREEN),
    ("DarkOrchid", DARK_ORCHID),
    ("YellowGreen", YELLOW_GREEN),
    ("Sienna", SIENNA),
    ("Brown", BROWN),
    ("DarkGray", DARK_GRAY),
    ("LightBlue", LIGHT_BLUE),
    ("GreenYellow", GREEN_YELLOW),
    ("PaleTurquoise", PALE_TURQUOISE),
    ("PowderBlue", POWDER_BLUE),
    ("FireBrick", FIRE_BRICK),
    ("DarkGoldenRod", DARK_GOLDENROD),
    ("MediumOrchid", MEDIUM_ORCHID),
    ("RosyBrown", ROSY_BROWN),
    ("DarkKhaki", DARK_KHAKI),
    ("Silver", SILVER),
    ("IndianRed", INDIAN_RED),
    ("Peru", PERU),
    ("Chocolate", CHOCOLATE),
    ("Tan", TAN),
    ("LightGray", LIGHT_GRAY),
    ("Thistle", THISTLE),
    ("Orchid", ORCHID),
    ("GoldenRod", GOLDEN_ROD),
    ("PaleVioletRed", PALE_VIOLET_RED),
    ("Crimson", CRIMSON),
    ("Gainsboro", GAINSBORO),
    ("Plum", PLUM),
    ("BurlyWood", BURLYWOOD),
    ("LightCyan", LIGHT_CYAN),
    ("Lavender", LAVENDER),
    ("DarkSalmon", DARK_SALMON),
    ("Violet", VIOLET),
    ("PaleGoldenRod", PALE_GOLDENROD),
    ("LightCoral", LIGHT_CORAL),
    ("Khaki", KHAKE),
    ("AliceBlue", ALICE_BLUE),
    ("HoneyDew", HONEY_DEW),
    ("Azure", AZURE),
    ("SandyBrown", SANDY_BROWN),
    ("Wheat", WHEAT),
    ("Beige", BEIGE),
    ("WhiteSmoke", WHITE_SMOKE),
    ("MintCream", MINT_CREAM),
    ("GhostWhite", GHOST_WHITE),
    ("Salmon", SALMON),
    ("AntiqueWhite", ANTIQUE_WHITE),
    ("Linen", LINEN),
    ("OldLace", OLDLACE),
    ("Red", RED),
    ("Fuchsia", FUCHSIA),
    ("Magenta", MAGENTA),
    ("DeepPink", DEEP_PINK),
    ("OrangeRed", ORANGE_RED),
    ("Tomato", TOMATO),
    ("HotPink", HOT_PINK),
    ("Coral", CORAL),
    ("DarkOrange", DARK_ORANGE),
    ("LightSalmon", LIGHT_SALMON),
    ("Orange", ORANGE),
    ("LightPink", LIGHT_PINK),
    ("Pink", PINK),
    ("Gold", GOLD),
    ("PeachPuff", PEACH_PUFF),
    ("NavajoWhite", NAVAJO_WHITE),
    ("Moccasin", MOCCASIN),
    ("Bisque", BISQUE),
    ("MistyRose", MISTY_ROSE),
    ("BlanchedAlmond", BLANCHED_ALMOND),
    ("PapayaWhip", PAPAYA_WHIP),
    ("LavenderBlush", LAVENDER_BLUSH),
    ("SeaShell", SEASHELL),
    ("Cornsilk", CORNSILK),
    ("LemonChiffon", LEMON_CHIFFON),
    ("FloralWhite", FLORAL_WHITE),
    ("Snow", SNOW),
    ("Yellow", YELLOW),
    ("LightYellow", LIGHT_YELLOW),
    ("Ivory", IVORY),
    ("White", WHITE),
    ("MediumSpringGreen", MEDIUM_SPRING_GREEN),
    ("LightGoldenRodYellow", LIGHT_GOLDENROD),
    ("MediumVioletRed", MEDIUM_VIOLET_RED),
    ("LightSteelBlue", LIGHT_STEEL_BLUE),
    ("LightSlateGray", LIGHT_SLATE_GRAY),
    ("MediumSlateBlue", MEDIUM_SLATE_BLUE),
    ("MediumSeaGreen", MEDIUM_SEA_GREEN),
    ("MediumAquaMarine", MEDUM_AQUA_MARINE),
    ("MediumTurquoise", MEDIUM_TURQOISE),
    ("DarkOliveGreen", DARK_OLIVE_GREEN),
    ("CornflowerBlue", CORNFLOWER_BLUE),
];

fn name_to_color() -> &'static HashMap<String, Color> {
    static MAP: OnceLock<HashMap<String, Color>> = OnceLock::new();
    MAP.get_or_init(|| NAMED_COLORS.iter().map(|(name, color)| (name.to_lowercase(), *color)).collect())
}

fn color_to_name() -> &'static HashMap<i32, &'static str> {
    static MAP: OnceLock<HashMap<i32, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| NAMED_COLORS.iter().map(|(name, color)| (color.get_rgb(), *name)).collect())
}

/// Finds a color for `value`, a web color name or one of the forms [`get_color`] reads, or answers
/// `default_color`. Port of `WebColors.getColorOrDefault(String, Color)`.
pub fn get_color_or_default(value: &str, default_color: Color) -> Color {
    get_color(value).unwrap_or(default_color)
}

/// The text of a color: its web color name when it has one, else its hex string. Port of
/// `WebColors.toString(Color)`.
pub fn to_string(color: Color) -> String {
    to_string_with(color, true)
}

/// The text of a color: its web color name if `use_name_if_possible` and it has one, else its hex
/// string. Port of `WebColors.toString(Color, boolean)`.
pub fn to_string_with(color: Color, use_name_if_possible: bool) -> String {
    if use_name_if_possible {
        if let Some(name) = to_color_name(color) {
            return name.to_string();
        }
    }
    to_hex_string(color)
}

/// The web color name of a color, `None` if it is not a web color. Port of
/// `WebColors.toColorName(Color)`.
pub fn to_color_name(color: Color) -> Option<&'static str> {
    color_to_name().get(&color.get_rgb()).copied()
}

/// The hex string of a color: `#rrggbb`, or `#rrggbbaa` when it is not opaque. Port of
/// `WebColors.toHexString(Color)`.
pub fn to_hex_string(color: Color) -> String {
    let rgb = color.get_rgb() as u32 & 0x00ff_ffff;
    let alpha = color.alpha();
    if alpha != 0xff {
        format!("#{rgb:06x}{alpha:02x}")
    } else {
        format!("#{rgb:06x}")
    }
}

/// The rgb string of a color: `rgb(r,g,b)`, or `rgba(r,g,b,a)` when it is not opaque (`a` is the
/// 0 to 255 alpha). Port of `WebColors.toRgbString(Color)`.
pub fn to_rgb_string(color: Color) -> String {
    let rgb = format!("{},{},{}", color.red(), color.green(), color.blue());
    let alpha = color.alpha();
    if alpha != 0xff {
        format!("rgba({rgb},{alpha})")
    } else {
        format!("rgb({rgb})")
    }
}

/// The web color name of a color, `None` if it is not a web color. Port of
/// `WebColors.toWebColorName(Color)`.
pub fn to_web_color_name(color: Color) -> Option<&'static str> {
    to_color_name(color)
}

/// Converts a string to a color as flexibly as Java does. It first looks for a web color name (any
/// case), then reads one of
///
/// ```text
/// #rrggbb   #rrggbbaa   0xrrggbb   0xrrggbbaa
/// rgb(red, green, blue)   rgba(red, green, blue, alpha)
/// ```
///
/// where red, green and blue are integers 0 to 255 and alpha is an integer, or a float 0.0 to 1.0.
/// `None` when the text is none of them. Port of `WebColors.getColor(String)`.
pub fn get_color(color_string: &str) -> Option<Color> {
    let value = color_string.trim().to_lowercase();
    if let Some(color) = name_to_color().get(&value) {
        return Some(*color);
    }
    parse_color(&value)
}

fn parse_color(color_string: &str) -> Option<Color> {
    if color_string.starts_with('#') || color_string.starts_with("0x") {
        return parse_hex_color(color_string);
    }
    if color_string.starts_with("rgba(") {
        return parse_rgba_color(color_string);
    }
    parse_rgb_color(color_string)
}

/// `parseHexColor`: `#rrggbb`, `#rrggbbaa`, `0xrrggbb` or `0xrrggbbaa`.
fn parse_hex_color(hex_string: &str) -> Option<Color> {
    let value = hex_string.trim();
    let digits = value.strip_prefix('#').or_else(|| value.strip_prefix("0x"))?;
    if digits.len() != 8 && digits.len() != 6 {
        return None;
    }
    let has_alpha = digits.len() == 8;
    // the alpha is the last 2 digits; the color wants it in the upper bits
    let arranged = if has_alpha { format!("{}{}", &digits[6..], &digits[..6]) } else { digits.to_string() };
    let color_value = i64::from_str_radix(&arranged, 16).ok()?;
    Some(if has_alpha { Color::from_argb_int(color_value as i32) } else { Color::from_rgb_int(color_value as i32) })
}

/// A color component of `rgb(...)`: an integer 0 to 255 (`new Color(r, g, b)` rejects others).
fn component(text: &str) -> Option<u8> {
    u8::try_from(text.parse::<i32>().ok()?).ok()
}

/// `parseRgbColor`: `rgb(red, green, blue)`, or the three numbers alone.
fn parse_rgb_color(rgb_string: &str) -> Option<Color> {
    let stripped: String = rgb_string.trim().chars().filter(|&c| c != ' ').collect();
    let value = match stripped.strip_prefix("rgb(").and_then(|v| v.strip_suffix(')')) {
        Some(inner) => inner,
        None => &stripped,
    };
    let split: Vec<&str> = value.split(',').collect();
    if split.len() != 3 {
        return None;
    }
    Some(Color::from_rgb(component(split[0])?, component(split[1])?, component(split[2])?))
}

/// `parseRgbaColor`: `rgba(red, green, blue, alpha)`.
fn parse_rgba_color(rgba_string: &str) -> Option<Color> {
    let stripped: String = rgba_string.chars().filter(|&c| c != ' ').collect();
    let value = match stripped.strip_prefix("rgba(").and_then(|v| v.strip_suffix(')')) {
        Some(inner) => inner,
        None => &stripped,
    };
    let split: Vec<&str> = value.split(',').collect();
    if split.len() != 4 {
        return None;
    }
    Some(Color::from_rgba(
        component(split[0])?,
        component(split[1])?,
        component(split[2])?,
        parse_alpha(split[3])?,
    ))
}

/// `parseAlpha`: a float 0.0 to 1.0 is a fraction of 255, an integer is truncated to 8 bits.
fn parse_alpha(text: &str) -> Option<u8> {
    if text.contains('.') {
        let value: f32 = text.parse().ok()?;
        Some(((value * 255.0 + 0.5) as i32 & 0xff) as u8)
    } else {
        Some((text.parse::<i32>().ok()? & 0xff) as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_found_in_any_case_and_trimmed() {
        assert_eq!(get_color("Blue"), Some(BLUE));
        assert_eq!(get_color("  LIGHTSKYBLUE "), Some(LIGHT_SKY_BLUE));
        assert_eq!(get_color("blueviolet"), Some(BLUE_VIOLET));
        assert_eq!(get_color("notacolor"), None);
    }

    #[test]
    fn there_are_141_registered_colors_with_distinct_lower_case_names() {
        assert_eq!(NAMED_COLORS.len(), 141);
        assert_eq!(name_to_color().len(), 141);
    }

    #[test]
    fn hex_forms_read_with_and_without_alpha() {
        assert_eq!(get_color("#ff8000"), Some(Color::from_rgb(255, 128, 0)));
        assert_eq!(get_color("0xFF8000"), Some(Color::from_rgb(255, 128, 0)));
        assert_eq!(get_color("#ff800040"), Some(Color::from_rgba(255, 128, 0, 0x40)));
        assert_eq!(get_color("0xff800040"), Some(Color::from_rgba(255, 128, 0, 0x40)));
        assert_eq!(get_color("#ff80"), None);
        assert_eq!(get_color("#gg0000"), None);
    }

    #[test]
    fn rgb_and_rgba_forms() {
        assert_eq!(get_color("rgb(1, 2, 3)"), Some(Color::from_rgb(1, 2, 3)));
        assert_eq!(get_color("1,2,3"), Some(Color::from_rgb(1, 2, 3)));
        assert_eq!(get_color("rgb(1, 2)"), None);
        assert_eq!(get_color("rgb(256, 0, 0)"), None, "a component over 255 is not a color");
        assert_eq!(get_color("rgb(-1, 0, 0)"), None);
        assert_eq!(get_color("rgba(1, 2, 3, 128)"), Some(Color::from_rgba(1, 2, 3, 128)));
        assert_eq!(get_color("rgba(1, 2, 3, 0.5)"), Some(Color::from_rgba(1, 2, 3, 128)));
        assert_eq!(get_color("rgba(1, 2, 3, 1.0)"), Some(Color::from_rgba(1, 2, 3, 255)));
        assert_eq!(get_color("rgba(1, 2, 3, 300)"), Some(Color::from_rgba(1, 2, 3, 44)), "an integer alpha keeps 8 bits");
        assert_eq!(get_color("rgba(1, 2, 3)"), None);
    }

    #[test]
    fn text_forms_of_a_color() {
        assert_eq!(to_hex_string(Color::from_rgb(1, 2, 3)), "#010203");
        assert_eq!(to_hex_string(Color::from_rgba(1, 2, 3, 0x40)), "#01020340");
        assert_eq!(to_rgb_string(Color::from_rgb(1, 2, 3)), "rgb(1,2,3)");
        assert_eq!(to_rgb_string(Color::from_rgba(1, 2, 3, 4)), "rgba(1,2,3,4)");
        assert_eq!(to_string(Color::from_rgb(0, 0, 255)), "Blue");
        assert_eq!(to_string_with(Color::from_rgb(0, 0, 255), false), "#0000ff");
        assert_eq!(to_string(Color::from_rgb(1, 2, 3)), "#010203");
        assert_eq!(to_web_color_name(Color::from_rgb(1, 2, 3)), None);
        assert_eq!(get_color_or_default("nope", RED), RED);
    }

    #[test]
    fn a_color_with_two_names_is_named_by_the_last_registered() {
        // Aqua and Cyan are both #00ffff; Cyan is registered second
        assert_eq!(to_color_name(AQUA), Some("Cyan"));
        assert_eq!(get_color("aqua"), Some(CYAN));
    }
}
