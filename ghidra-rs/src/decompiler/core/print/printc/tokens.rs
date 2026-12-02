//! The operator tokens of the C language (the static `OpToken`s of `printc.cc`).
//!
//! Each is `static` data; the six comparison tokens link to their negations (`PrintC::PrintC`
//! assigns `negate` at construction in C++).

use crate::decompiler::core::print::language::{OpToken, TokenType};

macro_rules! tok {
    ($(#[$m:meta])* $id:ident, $name:literal, $p1:literal, $p2:literal, $stage:literal, $prec:literal, $assoc:literal, $kind:ident, $sp:literal, $bump:literal) => {
        $(#[$m])*
        pub static $id: OpToken = OpToken {
            name: $name,
            print1: $p1,
            print2: $p2,
            stage: $stage,
            precedence: $prec,
            associative: $assoc,
            kind: TokenType::$kind,
            spacing: $sp,
            bump: $bump,
            negate: None,
        };
    };
    ($(#[$m:meta])* $id:ident, $name:literal, $p1:literal, $p2:literal, $stage:literal, $prec:literal, $assoc:literal, $kind:ident, $sp:literal, $bump:literal, negate $neg:ident) => {
        $(#[$m])*
        pub static $id: OpToken = OpToken {
            name: $name,
            print1: $p1,
            print2: $p2,
            stage: $stage,
            precedence: $prec,
            associative: $assoc,
            kind: TokenType::$kind,
            spacing: $sp,
            bump: $bump,
            negate: Some(&$neg),
        };
    };
}

tok!(/// Hidden functional (that may force parentheses).
    HIDDEN, "hidden", "", "", 1, 70, false, HiddenFunction, 0, 0);
tok!(/// The sub-scope/namespace operator.
    SCOPE, "scope", "::", "", 2, 70, true, Binary, 0, 0);
tok!(/// The member operator.
    OBJECT_MEMBER, "object_member", ".", "", 2, 66, true, Binary, 0, 0);
tok!(/// The points-to-member operator.
    POINTER_MEMBER, "pointer_member", "->", "", 2, 66, true, Binary, 0, 0);
tok!(/// The array subscript operator.
    SUBSCRIPT, "subscript", "[", "]", 2, 66, false, PostSurround, 0, 0);
tok!(/// The function call operator.
    FUNCTION_CALL, "function_call", "(", ")", 2, 66, false, PostSurround, 0, 10);
tok!(/// The bitwise negate operator.
    BITWISE_NOT, "bitwise_not", "~", "", 1, 62, false, UnaryPrefix, 0, 0);
tok!(/// The boolean not operator.
    BOOLEAN_NOT, "boolean_not", "!", "", 1, 62, false, UnaryPrefix, 0, 0);
tok!(/// The unary minus operator.
    UNARY_MINUS, "unary_minus", "-", "", 1, 62, false, UnaryPrefix, 0, 0);
tok!(/// The unary plus operator.
    UNARY_PLUS, "unary_plus", "+", "", 1, 62, false, UnaryPrefix, 0, 0);
tok!(/// The address-of operator.
    ADDRESSOF, "addressof", "&", "", 1, 62, false, UnaryPrefix, 0, 0);
tok!(/// The pointer dereference operator.
    DEREFERENCE, "dereference", "*", "", 1, 62, false, UnaryPrefix, 0, 0);
tok!(/// The type cast operator.
    TYPECAST, "typecast", "(", ")", 2, 62, false, PreSurround, 0, 0);
tok!(/// The multiplication operator.
    MULTIPLY, "multiply", "*", "", 2, 54, true, Binary, 1, 0);
tok!(/// The division operator.
    DIVIDE, "divide", "/", "", 2, 54, false, Binary, 1, 0);
tok!(/// The modulo operator.
    MODULO, "modulo", "%", "", 2, 54, false, Binary, 1, 0);
tok!(/// The binary addition operator.
    BINARY_PLUS, "binary_plus", "+", "", 2, 50, true, Binary, 1, 0);
tok!(/// The binary subtraction operator.
    BINARY_MINUS, "binary_minus", "-", "", 2, 50, false, Binary, 1, 0);
tok!(/// The left shift operator.
    SHIFT_LEFT, "shift_left", "<<", "", 2, 46, false, Binary, 1, 0);
tok!(/// The right shift operator.
    SHIFT_RIGHT, "shift_right", ">>", "", 2, 46, false, Binary, 1, 0);
tok!(/// The signed right shift operator.
    SHIFT_SRIGHT, "shift_sright", ">>", "", 2, 46, false, Binary, 1, 0);
tok!(/// The less than operator.
    LESS_THAN, "less_than", "<", "", 2, 42, false, Binary, 1, 0, negate GREATER_EQUAL);
tok!(/// The less than or equal operator.
    LESS_EQUAL, "less_equal", "<=", "", 2, 42, false, Binary, 1, 0, negate GREATER_THAN);
tok!(/// The greater than operator.
    GREATER_THAN, "greater_than", ">", "", 2, 42, false, Binary, 1, 0, negate LESS_EQUAL);
tok!(/// The greater than or equal operator.
    GREATER_EQUAL, "greater_equal", ">=", "", 2, 42, false, Binary, 1, 0, negate LESS_THAN);
tok!(/// The equal operator.
    EQUAL, "equal", "==", "", 2, 38, false, Binary, 1, 0, negate NOT_EQUAL);
tok!(/// The not equal operator.
    NOT_EQUAL, "not_equal", "!=", "", 2, 38, false, Binary, 1, 0, negate EQUAL);
tok!(/// The bitwise and operator.
    BITWISE_AND, "bitwise_and", "&", "", 2, 34, true, Binary, 1, 0);
tok!(/// The bitwise xor operator.
    BITWISE_XOR, "bitwise_xor", "^", "", 2, 30, true, Binary, 1, 0);
tok!(/// The bitwise or operator.
    BITWISE_OR, "bitwise_or", "|", "", 2, 26, true, Binary, 1, 0);
tok!(/// The boolean and operator.
    BOOLEAN_AND, "boolean_and", "&&", "", 2, 22, false, Binary, 1, 0);
tok!(/// The boolean xor operator.
    BOOLEAN_XOR, "boolean_xor", "^^", "", 2, 20, false, Binary, 1, 0);
tok!(/// The boolean or operator.
    BOOLEAN_OR, "boolean_or", "||", "", 2, 18, false, Binary, 1, 0);
tok!(/// The assignment operator.
    ASSIGNMENT, "assignment", "=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The comma operator (for parameter lists).
    COMMA, "comma", ",", "", 2, 2, true, Binary, 0, 0);
tok!(/// The `new` operator.
    NEW_OP, "new_op", "", "", 2, 62, false, Space, 1, 0);
tok!(/// The in-place multiplication operator.
    MULTEQUAL, "multequal", "*=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place division operator.
    DIVEQUAL, "divequal", "/=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place modulo operator.
    REMEQUAL, "remequal", "%=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place addition operator.
    PLUSEQUAL, "plusequal", "+=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place subtraction operator.
    MINUSEQUAL, "minusequal", "-=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place left shift operator.
    LEFTEQUAL, "leftequal", "<<=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place right shift operator.
    RIGHTEQUAL, "rightequal", ">>=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place bitwise and operator.
    ANDEQUAL, "andequal", "&=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place bitwise or operator.
    OREQUAL, "orequal", "|=", "", 2, 14, false, Binary, 1, 5);
tok!(/// The in-place bitwise xor operator.
    XOREQUAL, "xorequal", "^=", "", 2, 14, false, Binary, 1, 5);
tok!(/// Type declaration involving a space (identifier or adornment).
    TYPE_EXPR_SPACE, "type_expr_space", "", "", 2, 10, false, Space, 1, 0);
tok!(/// Type declaration with no space.
    TYPE_EXPR_NOSPACE, "type_expr_nospace", "", "", 2, 10, false, Space, 0, 0);
tok!(/// Pointer adornment for a type declaration.
    PTR_EXPR, "ptr_expr", "*", "", 1, 62, false, UnaryPrefix, 0, 0);
tok!(/// Array adornment for a type declaration.
    ARRAY_EXPR, "array_expr", "[", "]", 2, 66, false, PostSurround, 1, 0);
tok!(/// The concatenation operator for enumerated values.
    ENUM_CAT, "enum_cat", "|", "", 2, 26, true, Binary, 0, 0);

/// An empty token (`PrintC::EMPTY_STRING`).
pub const EMPTY_STRING: &str = "";
/// The `{` token.
pub const OPEN_CURLY: &str = "{";
/// The `}` token.
pub const CLOSE_CURLY: &str = "}";
/// The `;` token.
pub const SEMICOLON: &str = ";";
/// The `:` token.
pub const COLON: &str = ":";
/// The `=` token.
pub const EQUALSIGN: &str = "=";
/// The `,` token.
pub const COMMA_STR: &str = ",";
/// The `...` token.
pub const DOTDOTDOT: &str = "...";
/// The `void` keyword.
pub const KEYWORD_VOID: &str = "void";
/// The `true` keyword.
pub const KEYWORD_TRUE: &str = "true";
/// The `false` keyword.
pub const KEYWORD_FALSE: &str = "false";
/// The `if` keyword.
pub const KEYWORD_IF: &str = "if";
/// The `else` keyword.
pub const KEYWORD_ELSE: &str = "else";
/// The `do` keyword.
pub const KEYWORD_DO: &str = "do";
/// The `while` keyword.
pub const KEYWORD_WHILE: &str = "while";
/// The `for` keyword.
pub const KEYWORD_FOR: &str = "for";
/// The `goto` keyword.
pub const KEYWORD_GOTO: &str = "goto";
/// The `break` keyword.
pub const KEYWORD_BREAK: &str = "break";
/// The `continue` keyword.
pub const KEYWORD_CONTINUE: &str = "continue";
/// The `case` keyword.
pub const KEYWORD_CASE: &str = "case";
/// The `switch` keyword.
pub const KEYWORD_SWITCH: &str = "switch";
/// The `default` keyword.
pub const KEYWORD_DEFAULT: &str = "default";
/// The `return` keyword.
pub const KEYWORD_RETURN: &str = "return";
/// The `new` keyword.
pub const KEYWORD_NEW: &str = "new";
/// The token printed for a `PTRSUB` relative to a `TypePointerRel` (`typePointerRelToken`).
pub const TYPE_POINTER_REL_TOKEN: &str = "ADJ";
