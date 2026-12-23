
/* DWARF original prototype: Node *
   parseType(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

Node * __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseType(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *this)

{
  char cVar1;
  Kind KVar2;
  int iVar3;
  bool bVar4;
  uint uVar5;
  BlockMeta *pBVar6;
  Node **dest;
  byte *pbVar7;
  ushort uVar8;
  uint uVar9;
  uint uVar10;
  size_t sVar11;
  char *extraout_r1;
  char *pcVar12;
  Node *pNVar13;
  byte *pbVar14;
  Node *pNVar15;
  char *pcVar16;
  char (*args_1) [9];
  char (*args_1_00) [11];
  Node *pNVar17;
  Node **ppNVar18;
  byte *pbVar19;
  Node *pNVar20;
  undefined4 uVar21;
  BlockMeta *pBVar22;
  BlockMeta **ppBVar23;
  int iVar24;
  usize len;
  int iVar25;
  Node **src;
  bool local_31;
  Node *local_30;
  basic_string_view<char,_std::__1::char_traits<char>_> local_2c;
  Node *local_24;
  
                    /* Unresolved local var: Node * Result@[???] */
  pNVar15 = (Node *)this->First;
  pNVar20 = (Node *)this->Last;
  uVar9 = (int)pNVar20 - (int)pNVar15;
  local_30 = (Node *)0x0;
  if (uVar9 == 0) {
switchD_0002692c_caseD_42:
    pNVar15 = parseClassEnumType(this);
    goto LAB_000271e8;
  }
  cVar1 = *(char *)&pNVar15->_vptr_Node;
  switch(cVar1) {
  case 'A':
                    /* Unresolved local var: Node * Dimension@[DW_OP_breg13(sp): +20]
                       Unresolved local var: Node * Ty@[???] */
    pNVar17 = (Node *)((int)&pNVar15->_vptr_Node + 1);
    this->First = (char *)pNVar17;
    local_24 = (Node *)0x0;
    if (pNVar20 == pNVar17) {
LAB_00027a84:
                    /* Unresolved local var: Node * DimExpr@[???] */
      pNVar20 = parseExpr(this);
      if ((pNVar20 == (Node *)0x0) || (pcVar16 = this->First, pcVar16 == this->Last))
      goto LAB_00027b40;
      pNVar15 = (Node *)0x0;
      if (*pcVar16 != '_') goto LAB_000271e8;
      this->First = pcVar16 + 1;
      local_24 = pNVar20;
    }
    else {
      if (*(byte *)&pNVar17->_vptr_Node - 0x30 < 10) {
        pNVar13 = pNVar17;
        do {
                    /* Unresolved local var: char * Tmp@[???] */
          pNVar15 = (Node *)((int)&pNVar15->_vptr_Node + 1);
          if (9 < *(byte *)&pNVar13->_vptr_Node - 0x30) {
            pNVar20 = pNVar15;
            break;
          }
          pNVar13 = (Node *)((int)&pNVar13->_vptr_Node + 1);
          this->First = (char *)pNVar13;
        } while (pNVar13 != pNVar20);
        local_2c.__size_ = (int)pNVar20 - (int)pNVar17;
        local_2c.__data_ = (value_type *)pNVar17;
        local_24 = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                             (this,&local_2c);
        pcVar16 = this->First;
        pNVar15 = (Node *)0x0;
        if ((pcVar16 == this->Last) || (*pcVar16 != '_')) goto LAB_000271e8;
        pcVar16 = pcVar16 + 1;
      }
      else {
        if (*(char *)&pNVar17->_vptr_Node != '_') goto LAB_00027a84;
        pcVar16 = (char *)((int)&pNVar15->_vptr_Node + 2);
      }
      this->First = pcVar16;
    }
    local_2c.__data_ = (value_type *)parseType(this);
    if ((Node *)local_2c.__data_ == (Node *)0x0) {
LAB_00027b40:
      pNVar15 = (Node *)0x0;
    }
    else {
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::ArrayType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(Node **)&local_2c,&local_24);
    }
    goto LAB_000271e8;
  default:
    goto switchD_0002692c_caseD_42;
  case 'C':
                    /* Unresolved local var: Node * P@[DW_OP_breg13(sp): +12] */
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    local_2c.__data_ = (value_type *)parseType(this);
    if ((Node *)local_2c.__data_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar15 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_const_char_(&)[9]>
                        (this,(Node **)&local_2c,args_1);
    goto LAB_000271f0;
  case 'D':
    if (uVar9 < 2) {
      return (Node *)0x0;
    }
    cVar1 = *(char *)((int)&pNVar15->_vptr_Node + 1);
    switch(cVar1) {
    case 'A':
                    /* Unresolved local var: char c@[???] */
      if (uVar9 == 2) {
LAB_00027e8c:
        this->First = (char *)((int)&pNVar15->_vptr_Node + 3);
        return (Node *)0x0;
      }
      cVar1 = *(char *)((int)&pNVar15->_vptr_Node + 2);
      this->First = (char *)((int)&pNVar15->_vptr_Node + 3);
      switch(cVar1) {
      case 'i':
        pcVar16 = "_Sat unsigned _Accum";
LAB_00027f94:
        pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[7]>
                            (this,(char (*) [7])(pcVar16 + 0xe));
        return pNVar15;
      case 'j':
        pcVar16 = "unsigned _Accum";
        break;
      default:
        return (Node *)0x0;
      case 'l':
        pcVar16 = "long _Accum";
        goto LAB_00028114;
      case 'm':
        pcVar16 = "unsigned long _Accum";
LAB_00028150:
        pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[21]>
                            (this,(char (*) [21])pcVar16);
        return pNVar15;
      case 's':
        pcVar16 = "_Sat unsigned short _Accum";
LAB_00028168:
        pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[13]>
                            (this,(char (*) [13])(pcVar16 + 0xe));
        return pNVar15;
      case 't':
        pcVar16 = "_Sat unsigned short _Accum";
LAB_0002812c:
        pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[22]>
                            (this,(char (*) [22])(pcVar16 + 5));
        return pNVar15;
      }
      break;
    case 'B':
    case 'U':
                    /* Unresolved local var: bool Signed@[DW_OP_breg13(sp): +7]
                       Unresolved local var: Node * Size@[DW_OP_breg13(sp): +20] */
      pNVar17 = (Node *)((int)&pNVar15->_vptr_Node + 2);
      this->First = (char *)pNVar17;
      local_31 = cVar1 == 'B';
      if ((pNVar20 == pNVar17) || (9 < *(byte *)&pNVar17->_vptr_Node - 0x30)) {
        local_24 = parseExpr(this);
        if (local_24 == (Node *)0x0) {
          return (Node *)0x0;
        }
      }
      else {
                    /* Unresolved local var: char * Tmp@[???] */
        pNVar13 = (Node *)((int)&pNVar15->_vptr_Node + 2);
        pNVar15 = pNVar17;
        do {
          if (9 < *(byte *)&pNVar15->_vptr_Node - 0x30) {
            pNVar20 = pNVar13;
            break;
          }
          pNVar15 = (Node *)((int)&pNVar15->_vptr_Node + 1);
          pNVar13 = (Node *)((int)&pNVar13->_vptr_Node + 1);
          this->First = (char *)pNVar15;
        } while (pNVar15 != pNVar20);
        local_2c.__size_ = (int)pNVar20 - (int)pNVar17;
        local_2c.__data_ = (value_type *)pNVar17;
        local_24 = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                             (this,&local_2c);
      }
      pcVar16 = this->First;
      if (pcVar16 == this->Last) {
        return (Node *)0x0;
      }
      if (*pcVar16 != '_') {
        return (Node *)0x0;
      }
      this->First = pcVar16 + 1;
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::BitIntType,_(anonymous_namespace)::itanium_demangle::Node_*&,_bool_&>
                          (this,&local_24,&local_31);
      goto LAB_000271f0;
    default:
      return (Node *)0x0;
    case 'F':
                    /* Unresolved local var: Node * DimensionNumber@[DW_OP_breg13(sp): +12] */
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      bVar4 = consumeIf(this,(string_view)0x30001295e);
      if (!bVar4) {
        pbVar7 = (byte *)this->First;
        pbVar14 = (byte *)this->Last;
        if (pbVar14 == pbVar7) {
          local_2c.__data_ = (byte *)0x0;
          local_2c.__size_ = 0;
        }
        else {
          local_2c.__size_ = 0;
          local_2c.__data_ = (byte *)0x0;
          if (*pbVar7 - 0x30 < 10) {
            pbVar19 = pbVar7;
            do {
              if (9 < *pbVar19 - 0x30) goto LAB_00027f28;
              pbVar19 = pbVar19 + 1;
              this->First = (char *)pbVar19;
            } while (pbVar19 != pbVar14);
            pbVar19 = pbVar14;
LAB_00027f28:
            local_2c.__size_ = (int)pbVar19 - (int)pbVar7;
            local_2c.__data_ = pbVar7;
          }
        }
        local_2c.__data_ =
             (value_type *)
             make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                       (this,&local_2c);
        pcVar16 = this->First;
        if (pcVar16 == this->Last) {
          return (Node *)0x0;
        }
        if (*pcVar16 == '_') {
          this->First = pcVar16 + 1;
          pNVar15 = make<(anonymous_namespace)::itanium_demangle::BinaryFPType,_(anonymous_namespace)::itanium_demangle::Node_*&>
                              (this,(Node **)&local_2c);
          return pNVar15;
        }
        return (Node *)0x0;
      }
      pcVar16 = "std::bfloat16_t";
      break;
    case 'K':
    case 'k':
                    /* Unresolved local var: string_view Kind@[DW_OP_breg13(sp): +12]
                       Unresolved local var: Node * Constraint@[DW_OP_breg13(sp): +20] */
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      local_2c.__size_ = 0xf;
      local_2c.__data_ = (value_type *)" decltype(auto)";
      if (cVar1 == 'k') {
        local_2c.__size_ = 5;
        local_2c.__data_ = (value_type *)" auto";
      }
      local_24 = parseName(this,(NameState *)0x0);
      if (local_24 == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&>
                          (this,&local_24,&local_2c);
      return pNVar15;
    case 'O':
    case 'o':
    case 'w':
    case 'x':
      goto switchD_0002692c_caseD_46;
    case 'R':
                    /* Unresolved local var: char c@[???] */
      if (uVar9 == 2) goto LAB_00027e8c;
      cVar1 = *(char *)((int)&pNVar15->_vptr_Node + 2);
      this->First = (char *)((int)&pNVar15->_vptr_Node + 3);
      switch(cVar1) {
      case 'i':
        pcVar16 = "_Sat unsigned _Fract";
        goto LAB_00027f94;
      case 'j':
        pcVar16 = "unsigned _Fract";
        break;
      default:
        return (Node *)0x0;
      case 'l':
        pcVar16 = "long _Fract";
        goto LAB_00028114;
      case 'm':
        pcVar16 = "unsigned long _Fract";
        goto LAB_00028150;
      case 's':
        pcVar16 = "_Sat unsigned short _Fract";
        goto LAB_00028168;
      case 't':
        pcVar16 = "_Sat unsigned short _Fract";
        goto LAB_0002812c;
      }
      break;
    case 'S':
      pNVar17 = (Node *)((int)&pNVar15->_vptr_Node + 2);
      this->First = (char *)pNVar17;
      uVar9 = (int)pNVar20 - (int)pNVar17;
      if (pNVar20 == pNVar17) {
        return (Node *)0x0;
      }
      if (uVar9 < 2) {
        return (Node *)0x0;
      }
      if (*(char *)&pNVar17->_vptr_Node != 'D') {
        return (Node *)0x0;
      }
      cVar1 = *(char *)((int)&pNVar15->_vptr_Node + 3);
      if (cVar1 == 'R') {
        if (uVar9 < 3) goto LAB_000280bc;
        KVar2 = pNVar15->K;
        this->First = &pNVar15->field_0x5;
        switch(KVar2) {
        case KNewExpr|KTemplateArgumentPack:
          pcVar16 = "_Sat _Fract";
          break;
        case KNewExpr|KParameterPackExpansion:
          pcVar16 = "_Sat unsigned _Fract";
          goto LAB_00028150;
        case KNewExpr|KTemplateArgs:
        case KNewExpr|KGlobalQualifiedName:
        case KNewExpr|KExpandedSpecialSubstitution:
        case KNewExpr|KSpecialSubstitution:
        case KNewExpr|KCtorDtorName:
        case KNewExpr|KDtorName:
          return (Node *)0x0;
        case KNewExpr|KForwardTemplateReference:
          pcVar16 = "_Sat long _Fract";
          goto LAB_00028198;
        case KNewExpr|KNameWithTemplateArgs:
          pcVar16 = "_Sat unsigned long _Fract";
          goto LAB_000281f8;
        case KNewExpr|KUnnamedTypeName:
          pcVar16 = "_Sat short _Fract";
          goto LAB_00028210;
        case KNewExpr|KClosureTypeName:
          pcVar16 = "_Sat unsigned short _Fract";
          goto LAB_000281b0;
        default:
          return (Node *)0x0;
        }
      }
      else {
        if (cVar1 != 'A') {
          return (Node *)0x0;
        }
                    /* Unresolved local var: char c@[???] */
        if (uVar9 < 3) {
LAB_000280bc:
          this->First = &pNVar15->field_0x5;
          return (Node *)0x0;
        }
        KVar2 = pNVar15->K;
        this->First = &pNVar15->field_0x5;
        switch(KVar2) {
        case KNewExpr|KTemplateArgumentPack:
          pcVar16 = "_Sat _Accum";
                    /* Unresolved local var: char c@[???] */
          break;
        case KNewExpr|KParameterPackExpansion:
          pcVar16 = "_Sat unsigned _Accum";
          goto LAB_00028150;
        case KNewExpr|KTemplateArgs:
        case KNewExpr|KGlobalQualifiedName:
        case KNewExpr|KExpandedSpecialSubstitution:
        case KNewExpr|KSpecialSubstitution:
        case KNewExpr|KCtorDtorName:
        case KNewExpr|KDtorName:
          return (Node *)0x0;
        case KNewExpr|KForwardTemplateReference:
          pcVar16 = "_Sat long _Accum";
LAB_00028198:
          pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[17]>
                              (this,(char (*) [17])pcVar16);
          return pNVar15;
        case KNewExpr|KNameWithTemplateArgs:
          pcVar16 = "_Sat unsigned long _Accum";
LAB_000281f8:
          pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[26]>
                              (this,(char (*) [26])pcVar16);
          return pNVar15;
        case KNewExpr|KUnnamedTypeName:
          pcVar16 = "_Sat short _Accum";
LAB_00028210:
          pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[18]>
                              (this,(char (*) [18])pcVar16);
          return pNVar15;
        case KNewExpr|KClosureTypeName:
          pcVar16 = "_Sat unsigned short _Accum";
LAB_000281b0:
          pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[27]>
                              (this,(char (*) [27])pcVar16);
          return pNVar15;
        default:
          return (Node *)0x0;
        }
      }
LAB_00028114:
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[12]>
                          (this,(char (*) [12])pcVar16);
      return pNVar15;
    case 'T':
    case 't':
      pNVar15 = parseDecltype(this);
      goto LAB_000271e8;
    case 'a':
      pcVar16 = "auto";
      goto LAB_00027e2c;
    case 'c':
      pcVar16 = "decltype(auto)";
      goto LAB_00027e4c;
    case 'd':
      pcVar16 = "decimal64";
      goto LAB_00027ea4;
    case 'e':
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[11]>
                          (this,(char (*) [11])"decimal128");
      return pNVar15;
    case 'f':
      pcVar16 = "decimal32";
LAB_00027ea4:
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[10]>
                          (this,(char (*) [10])pcVar16);
      return pNVar15;
    case 'h':
      pcVar16 = "half";
LAB_00027e2c:
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[5]>
                          (this,(char (*) [5])pcVar16);
      return pNVar15;
    case 'i':
      pcVar16 = "char32_t";
      goto LAB_00027ec4;
    case 'n':
      pcVar16 = "std::nullptr_t";
LAB_00027e4c:
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                          (this,(char (*) [15])pcVar16);
      return pNVar15;
    case 'p':
                    /* Unresolved local var: Node * Child@[DW_OP_breg13(sp): +12] */
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      local_2c.__data_ = (value_type *)parseType(this);
      if ((Node *)local_2c.__data_ == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::ParameterPackExpansion,_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(Node **)&local_2c);
      goto LAB_000271f0;
    case 's':
      pcVar16 = "char16_t";
LAB_00027ec4:
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[9]>
                          (this,(char (*) [9])pcVar16);
      return pNVar15;
    case 'u':
      this->First = (char *)((int)&pNVar15->_vptr_Node + 2);
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[8]>
                          (this,(char (*) [8])"char8_t");
      return pNVar15;
    case 'v':
      pNVar15 = parseVectorType(this);
      goto LAB_000271e8;
    }
    pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[16]>
                        (this,(char (*) [16])pcVar16);
    return pNVar15;
  case 'F':
switchD_0002692c_caseD_46:
    pNVar15 = parseFunctionType(this);
    goto LAB_000271e8;
  case 'G':
                    /* Unresolved local var: Node * P@[DW_OP_breg13(sp): +12] */
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    local_2c.__data_ = (value_type *)parseType(this);
    if ((Node *)local_2c.__data_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar15 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_const_char_(&)[11]>
                        (this,(Node **)&local_2c,args_1_00);
    goto LAB_000271f0;
  case 'K':
  case 'V':
  case 'r':
                    /* Unresolved local var: uintptr_t AfterQuals@[???] */
    uVar10 = (uint)(cVar1 == 'r');
    if (uVar10 < uVar9) {
      uVar5 = 1;
      if (cVar1 == 'r') {
        uVar5 = 2;
      }
      if (*(char *)((int)&pNVar15->_vptr_Node + uVar10) != 'V') {
        uVar5 = uVar10;
      }
      if ((uVar5 < uVar9) && (*(char *)((int)&pNVar15->_vptr_Node + uVar5) == 'K')) {
        uVar5 = uVar5 + 1;
      }
      if (uVar5 < uVar9) {
        cVar1 = *(char *)((int)&pNVar15->_vptr_Node + uVar5);
        if (cVar1 == 'F') goto switchD_0002692c_caseD_46;
        if ((cVar1 == 'D') && (uVar5 + 1 < uVar9)) {
          uVar9 = (uint)*(byte *)((int)&pNVar15->_vptr_Node + uVar5 + 1);
          uVar10 = uVar9 - 0x6f;
          if (((uVar10 < 10) && ((1 << (uVar10 & 0xff) & 0x301U) != 0)) || (uVar9 == 0x4f))
          goto switchD_0002692c_caseD_46;
        }
      }
    }
  case 'U':
    pNVar15 = parseQualifiedType(this);
LAB_000271e8:
    if (pNVar15 == (Node *)0x0) {
      return (Node *)0x0;
    }
    goto LAB_000271f0;
  case 'M':
                    /* Unresolved local var: Node * ClassType@[DW_OP_breg13(sp): +12]
                       Unresolved local var: Node * MemberType@[???] */
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    local_2c.__data_ = (value_type *)parseType(this);
    if (((Node *)local_2c.__data_ == (Node *)0x0) ||
       (local_24 = parseType(this), local_24 == (Node *)0x0)) goto LAB_00027b40;
    pNVar15 = make<(anonymous_namespace)::itanium_demangle::PointerToMemberType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                        (this,(Node **)&local_2c,&local_24);
    goto LAB_000271e8;
  case 'O':
                    /* Unresolved local var: Node * Ref@[DW_OP_breg13(sp): +12] */
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    local_2c.__data_ = (value_type *)parseType(this);
    if ((Node *)local_2c.__data_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_24 = (Node *)0x1;
    goto LAB_0002752c;
  case 'P':
                    /* Unresolved local var: Node * Ptr@[DW_OP_breg13(sp): +12] */
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    local_2c.__data_ = (value_type *)parseType(this);
    if ((Node *)local_2c.__data_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar15 = make<(anonymous_namespace)::itanium_demangle::PointerType,_(anonymous_namespace)::itanium_demangle::Node_*&>
                        (this,(Node **)&local_2c);
    goto LAB_000271f0;
  case 'R':
                    /* Unresolved local var: Node * Ref@[DW_OP_breg13(sp): +12] */
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    local_2c.__data_ = (value_type *)parseType(this);
    if ((Node *)local_2c.__data_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_24 = (Node *)0x0;
LAB_0002752c:
    pNVar15 = make<(anonymous_namespace)::itanium_demangle::ReferenceType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::ReferenceKind>
                        (this,(Node **)&local_2c,(ReferenceKind *)&local_24);
    goto LAB_000271f0;
  case 'S':
    if ((1 < uVar9) && (*(char *)((int)&pNVar15->_vptr_Node + 1) == 't'))
    goto switchD_0002692c_caseD_42;
                    /* Unresolved local var: bool IsSubst@[DW_OP_breg13(sp): +20] */
    local_24 = (Node *)((uint)local_24 & 0xffffff00);
    pNVar15 = parseUnscopedName(this,(NameState *)0x0,(bool *)&local_24);
    if (pNVar15 == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_30 = pNVar15;
    if ((this->Last == this->First) || (*this->First != 'I')) {
      if (((uint)local_24 & 0xff) != 0) {
        return pNVar15;
      }
    }
    else {
      if ((((uint)local_24 & 0xff) != 0) && ((this->TryToParseTemplateArgs & 1U) == 0)) {
        return pNVar15;
      }
                    /* Unresolved local var: Node * TA@[DW_OP_breg13(sp): +12] */
      if (((uint)local_24 & 0xff) == 0) goto LAB_000276d0;
LAB_000276dc:
      local_2c.__data_ = (value_type *)parseTemplateArgs(this,false);
      if ((Node *)local_2c.__data_ == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameWithTemplateArgs,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,&local_30,(Node **)&local_2c);
    }
    goto LAB_000271f0;
  case 'T':
    if (((1 < uVar9) && (uVar9 = *(byte *)((int)&pNVar15->_vptr_Node + 1) - 0x65, uVar9 < 0x11)) &&
       ((1 << (uVar9 & 0xff) & 0x14001U) != 0)) goto switchD_0002692c_caseD_42;
    pNVar15 = parseTemplateParam(this);
    if (pNVar15 == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_30 = pNVar15;
    if (((this->TryToParseTemplateArgs == true) && (this->Last != this->First)) &&
       (*this->First == 'I')) {
LAB_000276d0:
      PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U>::push_back
                (&this->Subs,&local_30);
      goto LAB_000276dc;
    }
    goto LAB_000271f0;
  case 'a':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) {
LAB_00028220:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pcVar16 = "signed char";
    goto LAB_000279f8;
  case 'b':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pcVar16 = "bool";
      pBVar22 = pBVar6;
    }
    else {
      pcVar16 = "bool";
    }
    goto LAB_00027a2c;
  case 'c':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pcVar16 = "char";
      pBVar22 = pBVar6;
    }
    else {
      pcVar16 = "char";
    }
    goto LAB_00027a2c;
  case 'd':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "double";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 6;
    break;
  case 'e':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pcVar16 = "long double";
      pBVar22 = pBVar6;
    }
    else {
      pcVar16 = "long double";
    }
LAB_000279f8:
    pBVar22->Current = sVar11 + 0x10;
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 0xb;
    break;
  case 'f':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pcVar16 = "float";
      pBVar22 = pBVar6;
    }
    else {
      pcVar16 = "float";
    }
    goto LAB_000278e4;
  case 'g':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "__float128";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 10;
    break;
  case 'h':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pcVar16 = "unsigned char";
    goto LAB_00027918;
  case 'i':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pcVar16 = "int";
    goto LAB_000278b0;
  case 'j':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "unsigned int";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 0xc;
    break;
  case 'l':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pcVar16 = "long";
      pBVar22 = pBVar6;
    }
    else {
      pcVar16 = "long";
    }
    goto LAB_00027a2c;
  case 'm':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pcVar16 = "unsigned long";
      pBVar22 = pBVar6;
    }
    else {
      pcVar16 = "unsigned long";
    }
LAB_00027918:
    pBVar22->Current = sVar11 + 0x10;
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 0xd;
    break;
  case 'n':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "__int128";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 8;
    uVar8 = *(ushort *)((int)&pBVar22[1].Current + sVar11 + 1);
    *(undefined1 *)((int)&pBVar22[1].Current + sVar11) = 8;
    goto LAB_00027a58;
  case 'o':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "unsigned __int128";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 0x11;
    break;
  case 's':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pcVar16 = "short";
LAB_000278e4:
    pBVar22->Current = sVar11 + 0x10;
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 5;
    break;
  case 't':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "unsigned short";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 0xe;
    break;
  case 'u':
                    /* Unresolved local var: string_view Res@[DW_OP_breg13(sp): +12] */
    pNVar17 = (Node *)((int)&pNVar15->_vptr_Node + 1);
    this->First = (char *)pNVar17;
                    /* Unresolved local var: string_view R@[DW_OP_breg13(sp): +12]
                       Unresolved local var: size_t Int@[???] */
    if (pNVar20 == pNVar17) {
      return (Node *)0x0;
    }
    if (*(byte *)&pNVar17->_vptr_Node - 0x3a < 0xfffffff6) {
      return (Node *)0x0;
    }
    local_2c.__size_ = 0;
    iVar3 = 0;
    do {
      iVar25 = iVar3;
      local_2c.__data_ = (value_type *)((int)&pNVar15->_vptr_Node + iVar25 + 2);
      this->First = (char *)local_2c.__data_;
      iVar24 = (uint)*(byte *)((int)&pNVar15->_vptr_Node + iVar25 + 1) + local_2c.__size_ * 10;
      local_2c.__size_ = iVar24 - 0x30;
      if ((Node *)local_2c.__data_ == pNVar20) break;
      iVar3 = iVar25 + 1;
    } while (*(byte *)&((Node *)local_2c.__data_)->_vptr_Node - 0x30 < 10);
    if ((uVar9 - iVar25) - 2 < local_2c.__size_) {
      return (Node *)0x0;
    }
    iVar25 = iVar25 + iVar24;
    pNVar17 = (Node *)((int)pNVar15 + iVar25 + -0x2e);
    this->First = (char *)pNVar17;
    if (local_2c.__size_ == 0) {
      return (Node *)0x0;
    }
    if ((pNVar17 == pNVar20) || (*(char *)((int)pNVar15 + iVar25 + -0x2e) != 'I')) {
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&>
                          (this,&local_2c);
    }
    else {
      this->First = (char *)((int)pNVar15 + iVar25 + -0x2d);
                    /* Unresolved local var: Node * BaseType@[DW_OP_breg13(sp): +20] */
      local_24 = parseType(this);
      pcVar16 = (char *)0x0;
      pcVar12 = extraout_r1;
      if (local_24 != (Node *)0x0) {
        pcVar16 = this->First;
        pcVar12 = this->Last;
      }
      if (local_24 == (Node *)0x0 || pcVar16 == pcVar12) {
        return (Node *)0x0;
      }
      if (*pcVar16 != 'E') {
        return (Node *)0x0;
      }
      this->First = pcVar16 + 1;
      pNVar15 = make<(anonymous_namespace)::itanium_demangle::TransformedType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,&local_2c,&local_24);
    }
LAB_000271f0:
    ppNVar18 = (this->Subs).Last;
    if (ppNVar18 == (this->Subs).Cap) {
      src = (this->Subs).First;
                    /* Unresolved local var: size_t S@[???] */
      len = (int)ppNVar18 - (int)src;
      if (src == (this->Subs).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
        dest = malloc(len * 2);
        if (dest == (Node **)0x0) goto LAB_00028224;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg5(r5): 0; DW_OP_lit2; DW_OP_shra;
                       DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg5(r5): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
        memmoveFast((____u8)dest,(____u8)src,len);
        (this->Subs).First = dest;
      }
      else {
        dest = realloc(src,len * 2);
        (this->Subs).First = dest;
        if (dest == (Node **)0x0) {
LAB_00028224:
                    /* WARNING: Subroutine does not return */
          abort();
        }
      }
      ppNVar18 = (Node **)((int)dest + len);
      (this->Subs).Cap = dest + ((int)len >> 1);
    }
    *ppNVar18 = pNVar15;
    (this->Subs).Last = ppNVar18 + 1;
    return pNVar15;
  case 'v':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pcVar16 = "void";
LAB_00027a2c:
    pBVar22->Current = sVar11 + 0x10;
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 4;
    break;
  case 'w':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "wchar_t";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 7;
    break;
  case 'x':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "long long";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 9;
    break;
  case 'y':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pBVar22 = pBVar6;
    }
    pBVar22->Current = sVar11 + 0x10;
    pcVar16 = "unsigned long long";
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 0x12;
    break;
  case 'z':
    ppBVar23 = &(this->ASTAllocator).Alloc.BlockList;
    pBVar22 = *ppBVar23;
    sVar11 = pBVar22->Current;
    this->First = (char *)((int)&pNVar15->_vptr_Node + 1);
    if (sVar11 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028220;
      sVar11 = 0;
      pBVar6->Next = pBVar22;
      pBVar6->Current = 0;
      *ppBVar23 = pBVar6;
      pcVar16 = "...";
      pBVar22 = pBVar6;
    }
    else {
      pcVar16 = "...";
    }
LAB_000278b0:
    pBVar22->Current = sVar11 + 0x10;
    pNVar15 = (Node *)((int)&pBVar22[1].Next + sVar11);
    pNVar15->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
    uVar21 = 3;
  }
  pNVar15->K = KNameType;
  uVar8 = *(ushort *)&pNVar15->field_0x5;
LAB_00027a58:
  pNVar15[1]._vptr_Node = (_func_int **)pcVar16;
  *(undefined4 *)&pNVar15[1].K = uVar21;
  *(ushort *)&pNVar15->field_0x5 = uVar8 & 0xf000 | 0x540;
  return pNVar15;
}

