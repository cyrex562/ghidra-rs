//! Special names: operators, constructors, RTTI, guards and so on (`MDSpecialName`).

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{append_string, insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDSpecialName(dmang, startIndexOffset)`.
    pub(crate) fn new_special_name(&mut self, start_index_offset: usize) -> ItemId {
        self.alloc(
            "MDSpecialName",
            start_index_offset,
            Item::SpecialName(SpecialName { rtti_number: -1, ..SpecialName::default() }),
        )
    }

    pub(crate) fn special_name(&self, id: ItemId) -> &SpecialName {
        match self.item_of(id) {
            Item::SpecialName(s) => s,
            _ => panic!("MdMang: item {id:?} is not an MDSpecialName"),
        }
    }

    pub(crate) fn special_name_mut(&mut self, id: ItemId) -> &mut SpecialName {
        match self.item_mut(id) {
            Item::SpecialName(s) => s,
            _ => panic!("MdMang: item {id:?} is not an MDSpecialName"),
        }
    }

    /// Records `name` inside a `parseInfoPush(offset, info)` / `parseInfoPop()` pair.
    fn special_name_simple(&mut self, id: ItemId, offset: usize, info: &str, name: &str) {
        self.parse_info_push(offset, info);
        self.special_name_mut(id).name = Some(name.to_string());
        self.parse_info_pop();
    }

    /// `MDSpecialName.parseInternal`.
    pub(crate) fn parse_special_name(&mut self, id: ItemId) -> MdResult<()> {
        self.special_name_mut(id).is_qualified = true;
        match self.get_and_increment() {
            '0' => {
                self.parse_info_push(1, "constructor");
                let s = self.special_name_mut(id);
                s.is_constructor = true;
                s.name = Some(String::new());
                self.parse_info_pop();
            }
            '1' => {
                self.parse_info_push(1, "destructor");
                let s = self.special_name_mut(id);
                s.is_destructor = true;
                s.name = Some(String::new());
                self.parse_info_pop();
            }
            '2' => self.special_name_simple(id, 1, "operator new", "operator new"),
            '3' => self.special_name_simple(id, 1, "operator delete", "operator delete"),
            '4' => self.special_name_simple(id, 1, "operator=", "operator="),
            '5' => self.special_name_simple(id, 1, "operator>>", "operator>>"),
            '6' => self.special_name_simple(id, 1, "operator<<", "operator<<"),
            '7' => self.special_name_simple(id, 1, "operator!", "operator!"),
            '8' => self.special_name_simple(id, 1, "operator==", "operator=="),
            '9' => self.special_name_simple(id, 1, "operator!=", "operator!="),
            'A' => self.special_name_simple(id, 1, "operator[]", "operator[]"),
            'B' => {
                self.parse_info_push(1, "operator [type cast]");
                let s = self.special_name_mut(id);
                s.name = Some("operator".to_string());
                s.is_type_cast = true;
                self.parse_info_pop();
            }
            'C' => self.special_name_simple(id, 1, "operator->", "operator->"),
            'D' => self.special_name_simple(id, 1, "operator*", "operator*"),
            'E' => self.special_name_simple(id, 1, "operator++", "operator++"),
            'F' => self.special_name_simple(id, 1, "operator--", "operator--"),
            'G' => self.special_name_simple(id, 1, "operator-", "operator-"),
            'H' => self.special_name_simple(id, 1, "operator+", "operator+"),
            'I' => self.special_name_simple(id, 1, "operator& (address-of)", "operator&"),
            'J' => self.special_name_simple(id, 1, "operator->*", "operator->*"),
            'K' => self.special_name_simple(id, 1, "operator/", "operator/"),
            'L' => self.special_name_simple(id, 1, "operator%", "operator%"),
            'M' => self.special_name_simple(id, 1, "operator<", "operator<"),
            'N' => self.special_name_simple(id, 1, "operator<=", "operator<="),
            'O' => self.special_name_simple(id, 1, "operator>", "operator>"),
            'P' => self.special_name_simple(id, 1, "operator>=", "operator>="),
            'Q' => self.special_name_simple(id, 1, "operator,", "operator,"),
            'R' => self.special_name_simple(id, 1, "operator()", "operator()"),
            'S' => self.special_name_simple(id, 1, "operator~", "operator~"),
            'T' => self.special_name_simple(id, 1, "operator^", "operator^"),
            'U' => self.special_name_simple(id, 1, "operator|", "operator|"),
            'V' => self.special_name_simple(id, 1, "operator&&", "operator&&"),
            'W' => self.special_name_simple(id, 1, "operator||", "operator||"),
            'X' => self.special_name_simple(id, 1, "operator*=", "operator*="),
            'Y' => self.special_name_simple(id, 1, "operator+=", "operator+="),
            'Z' => self.special_name_simple(id, 1, "operator-=", "operator-="),
            '_' => self.parse_special_name_underscore(id)?,
            _ => self.special_name_simple(id, 1, "UNKNOWN OPERATOR TYPE", "ERROR UNKNOWN OPERATOR TYPE"),
        }
        Ok(())
    }

    /// The `case '_'` arm of `MDSpecialName.parseInternal`.
    fn parse_special_name_underscore(&mut self, id: ItemId) -> MdResult<()> {
        match self.get_and_increment() {
            '0' => self.special_name_simple(id, 2, "operator/=", "operator/="),
            '1' => self.special_name_simple(id, 2, "operator%=", "operator%="),
            '2' => self.special_name_simple(id, 2, "operator>>=", "operator>>="),
            '3' => self.special_name_simple(id, 2, "operator<<=", "operator<<="),
            '4' => self.special_name_simple(id, 2, "operator&=", "operator&="),
            '5' => self.special_name_simple(id, 2, "operator|=", "operator|="),
            '6' => self.special_name_simple(id, 2, "operator^=", "operator^="),
            '7' => self.special_name_simple(id, 2, "vftable", "`vftable'"),
            '8' => self.special_name_simple(id, 2, "vbtable", "`vbtable'"),
            '9' => self.special_name_simple(id, 2, "vcall", "`vcall'"),
            'A' => self.special_name_simple(id, 2, "typeof", "`typeof'"),
            'B' => self.special_name_simple(id, 2, "local static guard", "`local static guard'"),
            'C' => {
                self.parse_info_push(2, "string");
                let m = self.new_md_string();
                self.special_name_mut(id).mstring = Some(m);
                self.parse(m)?;
                let name = self.to_string_of(m);
                self.special_name_mut(id).name = Some(name);
                self.parse_info_pop();
            }
            'D' => self.special_name_simple(id, 2, "vbase destructor", "`vbase destructor'"),
            'E' => self.special_name_simple(id, 2, "vector deleting destructor", "`vector deleting destructor'"),
            'F' => self.special_name_simple(id, 2, "default constructor closure", "`default constructor closure'"),
            'G' => self.special_name_simple(id, 2, "scalar deleting destructor", "`scalar deleting destructor'"),
            'H' => self.special_name_simple(
                id,
                2,
                "vector constructor iterator",
                "`vector constructor iterator'",
            ),
            'I' => self.special_name_simple(id, 2, "vector destructor iterator", "`vector destructor iterator'"),
            'J' => self.special_name_simple(
                id,
                2,
                "vector vbase constructor iterator",
                "`vector vbase constructor iterator'",
            ),
            'K' => self.special_name_simple(id, 2, "virtual displacement map", "`virtual displacement map'"),
            'L' => self.special_name_simple(
                id,
                2,
                "eh vector constructor iterator",
                "`eh vector constructor iterator'",
            ),
            'M' => self.special_name_simple(
                id,
                2,
                "eh vector destructor iterator",
                "`eh vector destructor iterator'",
            ),
            'N' => self.special_name_simple(
                id,
                2,
                "eh vector vbase constructor iterator",
                "`eh vector vbase constructor iterator'",
            ),
            'O' => self.special_name_simple(id, 2, "copy constructor closure", "`copy constructor closure'"),
            'P' => {
                self.parse_info_push(2, "udt returning");
                let nested = self.new_special_name(0);
                self.parse(nested)?;
                let mut nested_builder = String::new();
                self.insert(nested, &mut nested_builder);
                insert_string(&mut nested_builder, "`udt returning'");
                self.special_name_mut(id).name = Some(nested_builder);
                self.parse_info_pop();
            }
            'Q' => self.special_name_simple(id, 2, "EH", ""),
            'R' => self.parse_special_name_rtti(id)?,
            'S' => self.special_name_simple(id, 2, "local vftable", "`local vftable'"),
            'T' => self.special_name_simple(
                id,
                2,
                "local vftable constructor closure",
                "`local vftable constructor closure'",
            ),
            'U' => self.special_name_simple(id, 2, "operator new[]", "operator new[]"),
            'V' => self.special_name_simple(id, 2, "operator delete[]", "operator delete[]"),
            'W' => self.special_name_simple(id, 2, "omni callsig", "`omni callsig'"),
            'X' => self.special_name_simple(id, 2, "placement delete closure", "`placement delete closure'"),
            'Y' => self.special_name_simple(id, 2, "placement delete[] closure", "`placement delete[] closure'"),
            '_' => self.parse_special_name_double_underscore(id)?,
            _ => self.special_name_simple(id, 2, "UNKNOWN OPERATOR TYPE", "ERROR UNKNOWN OPERATOR TYPE"),
        }
        Ok(())
    }

    /// The `case 'R'` arm (`?_R`): RTTI.
    fn parse_special_name_rtti(&mut self, id: ItemId) -> MdResult<()> {
        self.special_name_mut(id).is_qualified = false;
        match self.get_and_increment() {
            '0' => {
                self.special_name_mut(id).rtti_number = 0;
                self.parse_info_push(3, "RTTI Type Descriptor");
                let t = self.parse_data_type(false)?;
                self.parse(t)?;
                let mut rtti_builder = String::new();
                self.insert(t, &mut rtti_builder);
                append_string(&mut rtti_builder, " `RTTI Type Descriptor'");
                self.special_name_mut(id).name = Some(rtti_builder);
                self.parse_info_pop();
            }
            '1' => {
                self.special_name_mut(id).rtti_number = 1;
                self.parse_info_push(3, "RTTI Base Class Descriptor at [...]");
                let a = self.new_encoded_number(true);
                self.parse(a)?;
                let b = self.new_encoded_number(true);
                self.parse(b)?;
                let c = self.new_encoded_number(true);
                self.parse(c)?;
                let d = self.new_encoded_number(false);
                self.parse(d)?;
                let (a, b, c, d) =
                    (self.to_string_of(a), self.to_string_of(b), self.to_string_of(c), self.to_string_of(d));
                self.special_name_mut(id).name =
                    Some(format!("`RTTI Base Class Descriptor at ({a},{b},{c},{d})'"));
                self.parse_info_pop();
            }
            '2' => {
                self.special_name_mut(id).rtti_number = 2;
                self.special_name_simple(id, 3, "RTTI Base Class Array", "`RTTI Base Class Array'");
            }
            '3' => {
                self.special_name_mut(id).rtti_number = 3;
                self.special_name_simple(
                    id,
                    3,
                    "RTTI Class Hierarchy Descriptor",
                    "`RTTI Class Hierarchy Descriptor'",
                );
            }
            '4' => {
                self.special_name_mut(id).rtti_number = 4;
                self.special_name_simple(
                    id,
                    3,
                    "RTTI Complete Object Locator",
                    "`RTTI Complete Object Locator'",
                );
            }
            _ => {}
        }
        Ok(())
    }

    /// The `case '_'` arm nested inside `?__` (`MDSpecialName` third-level codes).
    fn parse_special_name_double_underscore(&mut self, id: ItemId) -> MdResult<()> {
        match self.get_and_increment() {
            'A' => self.special_name_simple(
                id,
                3,
                "managed vector constructor iterator",
                "`managed vector constructor iterator'",
            ),
            'B' => self.special_name_simple(
                id,
                3,
                "managed vector destructor iterator",
                "`managed vector destructor iterator'",
            ),
            'C' => self.special_name_simple(
                id,
                3,
                "eh vector copy constructor iterator",
                "`eh vector copy constructor iterator'",
            ),
            'D' => self.special_name_simple(
                id,
                3,
                "eh vector vbase copy constructor iterator",
                "`eh vector vbase copy constructor iterator'",
            ),
            'E' => {
                self.parse_info_push(3, "dynamic initializer for [Object]");
                let mut builder = self.special_name_embedded_object_text()?;
                append_string(&mut builder, "''");
                insert_string(&mut builder, "`dynamic initializer for '");
                self.special_name_mut(id).name = Some(builder);
                self.parse_info_pop();
            }
            'F' => {
                self.parse_info_push(3, "dynamic atexit destructor operator for [Object]");
                let mut builder = self.special_name_embedded_object_text()?;
                append_string(&mut builder, "''");
                insert_string(&mut builder, "`dynamic atexit destructor for '");
                self.special_name_mut(id).name = Some(builder);
                self.parse_info_pop();
            }
            'G' => self.special_name_simple(
                id,
                3,
                "vector copy constructor iterator",
                "`vector copy constructor iterator'",
            ),
            'H' => self.special_name_simple(
                id,
                3,
                "vector vbase copy constructor iterator",
                "`vector vbase copy constructor iterator'",
            ),
            'I' => self.special_name_simple(
                id,
                3,
                "managed vector copy constructor iterator",
                "`managed vector copy constructor iterator'",
            ),
            'J' => self.special_name_simple(id, 3, "local static thread guard", "`local static thread guard'"),
            'K' => {
                self.parse_info_push(3, "user defined literal");
                let fragment = self.new_fragment_name();
                self.parse(fragment)?;
                let mut frag_builder = String::new();
                self.insert(fragment, &mut frag_builder);
                insert_string(&mut frag_builder, "operator \"\" ");
                self.special_name_mut(id).name = Some(frag_builder);
                self.parse_info_pop();
            }
            _ => self.special_name_simple(id, 3, "UNKNOWN OPERATOR TYPE", "ERROR UNKNOWN OPERATOR TYPE"),
        }
        Ok(())
    }

    /// The shared body of the `_E` and `_F` arms: an embedded object or a basic name, inserted
    /// into a fresh builder.
    fn special_name_embedded_object_text(&mut self) -> MdResult<String> {
        let mut builder = String::new();
        if self.peek() == '?' {
            let obj = self.new_object_cpp(false);
            self.parse(obj)?;
            let obj = self.get_embedded_object(obj);
            self.insert(obj, &mut builder);
            self.parse_embedded_object_suffix();
        } else {
            let basic = self.new_basic_name();
            self.parse(basic)?;
            self.insert(basic, &mut builder);
        }
        Ok(builder)
    }

    /// `MDSpecialName.insert`.
    pub(crate) fn insert_special_name(&mut self, id: ItemId, sb: &mut String) {
        let s = self.special_name(id).clone();
        if s.is_constructor {
            match s.xtor_qual {
                Some(q) => self.insert(q, sb),
                None => insert_string(sb, "ctor"),
            }
        } else if s.is_destructor {
            match s.xtor_qual {
                Some(q) => self.insert(q, sb),
                None => insert_string(sb, "dtor"),
            }
            insert_string(sb, "~");
        } else {
            insert_string(sb, s.name.as_deref().unwrap_or("null"));
        }
        if s.is_type_cast {
            if let Some(t) = s.cast_type {
                append_string(sb, " ");
                self.insert(t, sb);
            } else if let Some(text) = s.cast_type_string.as_deref() {
                append_string(sb, " ");
                append_string(sb, text);
            }
        }
    }
}
