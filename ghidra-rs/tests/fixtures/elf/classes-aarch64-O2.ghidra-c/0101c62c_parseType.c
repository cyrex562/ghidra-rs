
/* WARNING: Type propagation algorithm not settling */
/* DWARF original prototype: Node *
   parseType(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

Node * __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseType(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *this)

{
  byte *pbVar1;
  char cVar2;
  byte bVar3;
  ulong uVar4;
  long lVar5;
  bool bVar6;
  BlockMeta *pBVar7;
  Node *pNVar8;
  Node *pNVar9;
  Node **__dest;
  char *pcVar10;
  char (*in_x2) [11];
  ushort uVar11;
  size_t sVar12;
  undefined8 uVar13;
  Node **ppNVar14;
  char *pcVar15;
  byte *pbVar16;
  uint uVar17;
  ulong uVar18;
  ulong uVar19;
  long lVar20;
  BlockMeta *pBVar21;
  size_t __n;
  Node **__src;
  string_view S;
  bool local_5c [4];
  Node *local_58;
  string_view local_50;
  Node *local_28;
  
                    /* Unresolved local var: Node * Result@[???] */
  pcVar15 = this->First;
  pbVar1 = (byte *)this->Last;
  local_58 = (Node *)0x0;
  uVar4 = (long)pbVar1 - (long)pcVar15;
  if (uVar4 == 0) {
switchD_0101c67c_caseD_42:
    pNVar9 = parseClassEnumType(this);
    goto joined_r0x0101d5f8;
  }
  cVar2 = *pcVar15;
  switch(cVar2) {
  case 'A':
                    /* Unresolved local var: Node * Dimension@[???]
                       Unresolved local var: Node * Ty@[???] */
    pbVar16 = (byte *)(pcVar15 + 1);
    local_28 = (Node *)0x0;
    this->First = (char *)pbVar16;
    if (pbVar1 == pbVar16) {
LAB_0101d578:
                    /* Unresolved local var: Node * DimExpr@[???] */
      pNVar8 = parseExpr(this);
      pNVar9 = (Node *)0x0;
      if (pNVar8 == (Node *)0x0) goto joined_r0x0101d5f8;
      pcVar15 = this->First;
      if ((pcVar15 == this->Last) || (*pcVar15 != '_')) {
        return (Node *)0x0;
      }
      this->First = pcVar15 + 1;
      local_28 = pNVar8;
    }
    else if (*pbVar16 - 0x30 < 10) {
      local_50 = parseNumber(this,false);
      local_28 = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                           (this,&local_50);
      pcVar15 = this->First;
      if (pcVar15 == this->Last) {
        return (Node *)0x0;
      }
      if (*pcVar15 != '_') {
        return (Node *)0x0;
      }
      this->First = pcVar15 + 1;
    }
    else {
      if (*pbVar16 != 0x5f) goto LAB_0101d578;
      this->First = pcVar15 + 2;
    }
    pNVar8 = parseType(this);
    local_50.__data_ = (value_type *)pNVar8;
    pNVar9 = (Node *)0x0;
    if (pNVar8 != (Node *)0x0) {
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::ArrayType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,(Node **)&local_50,&local_28);
    }
    goto joined_r0x0101d5f8;
  default:
    goto switchD_0101c67c_caseD_42;
  case 'C':
                    /* Unresolved local var: Node * P@[DW_OP_breg31(sp): +16] */
    this->First = pcVar15 + 1;
    pNVar9 = parseType(this);
    local_50.__data_ = (value_type *)pNVar9;
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_const_char_(&)[9]>
                       (this,(Node **)&local_50,(char (*) [9])in_x2);
    goto LAB_0101d038;
  case 'D':
    if (uVar4 < 2) {
      return (Node *)0x0;
    }
    cVar2 = pcVar15[1];
    pNVar9 = (Node *)0x0;
    switch(cVar2) {
    case 'A':
                    /* Unresolved local var: char c@[???] */
      if (uVar4 != 2) {
        bVar3 = pcVar15[2];
        this->First = pcVar15 + 3;
        if (0x6c < bVar3) {
          if (bVar3 == 0x6d) {
            pcVar15 = "unsigned long _Accum";
LAB_0101db50:
            pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[21]>
                               (this,(char (*) [21])pcVar15);
            return pNVar9;
          }
          if (bVar3 == 0x74) {
            pcVar15 = "_Sat unsigned short _Accum";
LAB_0101db80:
            pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[22]>
                               (this,(char (*) [22])(pcVar15 + 5));
            return pNVar9;
          }
          if (bVar3 != 0x73) {
            return (Node *)0x0;
          }
          pcVar15 = "_Sat unsigned short _Accum";
LAB_0101da74:
          pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[13]>
                             (this,(char (*) [13])(pcVar15 + 0xe));
          return pNVar9;
        }
        if (bVar3 == 0x69) {
          pcVar15 = "_Sat unsigned _Accum";
LAB_0101db2c:
          pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[7]>
                             (this,(char (*) [7])(pcVar15 + 0xe));
          return pNVar9;
        }
        if (bVar3 != 0x6a) {
          if (bVar3 != 0x6c) {
            return (Node *)0x0;
          }
          pcVar15 = "long _Accum";
                    /* Unresolved local var: char c@[???] */
          goto LAB_0101da0c;
        }
        pcVar15 = "unsigned _Accum";
        goto LAB_0101d86c;
      }
      goto LAB_0101d914;
    case 'B':
    case 'U':
                    /* Unresolved local var: bool Signed@[DW_OP_breg31(sp): +4]
                       Unresolved local var: Node * Size@[???] */
      local_5c[0] = cVar2 == 'B';
      pbVar16 = (byte *)(pcVar15 + 2);
      this->First = (char *)pbVar16;
      if ((pbVar1 == pbVar16) || (9 < *pbVar16 - 0x30)) {
        local_28 = parseExpr(this);
        if (local_28 == (Node *)0x0) {
          return (Node *)0x0;
        }
      }
      else {
        local_50 = parseNumber(this,false);
        local_28 = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                             (this,&local_50);
      }
      pcVar15 = this->First;
      if (pcVar15 == this->Last) {
        return (Node *)0x0;
      }
      if (*pcVar15 != '_') {
        return (Node *)0x0;
      }
      this->First = pcVar15 + 1;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::BitIntType,_(anonymous_namespace)::itanium_demangle::Node_*&,_bool_&>
                         (this,&local_28,local_5c);
      break;
    default:
      goto switchD_0101d0e8_caseD_43;
    case 'F':
                    /* Unresolved local var: Node * DimensionNumber@[DW_OP_breg31(sp): +16] */
      this->First = pcVar15 + 2;
      S.__size_ = 3;
      S.__data_ = (value_type *)"16b";
      bVar6 = consumeIf(this,S);
      if (!bVar6) {
        local_50 = parseNumber(this,false);
        pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                           (this,&local_50);
        pcVar15 = this->First;
        local_50.__data_ = (value_type *)pNVar9;
        if (pcVar15 == this->Last) {
          return (Node *)0x0;
        }
        if (*pcVar15 == '_') {
          this->First = pcVar15 + 1;
          pNVar9 = make<(anonymous_namespace)::itanium_demangle::BinaryFPType,_(anonymous_namespace)::itanium_demangle::Node_*&>
                             (this,(Node **)&local_50);
          return pNVar9;
        }
        return (Node *)0x0;
      }
      pcVar15 = "std::bfloat16_t";
LAB_0101d86c:
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[16]>
                         (this,(char (*) [16])pcVar15);
      return pNVar9;
    case 'K':
    case 'k':
                    /* Unresolved local var: string_view Kind@[DW_OP_breg31(sp): +16]
                       Unresolved local var: Node * Constraint@[???] */
      local_50.__data_ = " auto";
      if (cVar2 != 'k') {
        local_50.__data_ = " decltype(auto)";
      }
      local_50.__size_ = 5;
      if (cVar2 != 'k') {
        local_50.__size_ = 0xf;
      }
      this->First = pcVar15 + 2;
      local_28 = parseName(this,(NameState *)0x0);
      if (local_28 == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&>
                         (this,&local_28,&local_50);
      return pNVar9;
    case 'O':
    case 'o':
    case 'w':
    case 'x':
      goto switchD_0101c67c_caseD_46;
    case 'R':
                    /* Unresolved local var: char c@[???] */
      if (uVar4 != 2) {
        bVar3 = pcVar15[2];
        this->First = pcVar15 + 3;
        if (0x6c < bVar3) {
          if (bVar3 == 0x6d) {
            pcVar15 = "unsigned long _Fract";
            goto LAB_0101db50;
          }
          if (bVar3 == 0x74) {
            pcVar15 = "_Sat unsigned short _Fract";
            goto LAB_0101db80;
          }
          if (bVar3 != 0x73) {
            return (Node *)0x0;
          }
          pcVar15 = "_Sat unsigned short _Fract";
          goto LAB_0101da74;
        }
        if (bVar3 == 0x69) {
          pcVar15 = "_Sat unsigned _Fract";
          goto LAB_0101db2c;
        }
        if (bVar3 != 0x6a) {
          if (bVar3 != 0x6c) {
            return (Node *)0x0;
          }
          pcVar15 = "long _Fract";
          goto LAB_0101da0c;
        }
        pcVar15 = "unsigned _Fract";
        goto LAB_0101d86c;
      }
LAB_0101d914:
      pcVar15 = pcVar15 + 3;
LAB_0101d918:
      this->First = pcVar15;
      return (Node *)0x0;
    case 'S':
      pbVar16 = (byte *)(pcVar15 + 2);
      uVar4 = (long)pbVar1 - (long)pbVar16;
      this->First = (char *)pbVar16;
      if (pbVar1 == pbVar16) {
        return (Node *)0x0;
      }
      if (uVar4 < 2) {
        return (Node *)0x0;
      }
      if (*pbVar16 != 0x44) {
        return (Node *)0x0;
      }
      if (pcVar15[3] == 'R') {
        if (2 < uVar4) {
          bVar3 = pcVar15[4];
          this->First = pcVar15 + 5;
          if (0x6c < bVar3) {
            if (bVar3 == 0x6d) {
              pcVar15 = "_Sat unsigned long _Fract";
              goto LAB_0101dc28;
            }
            if (bVar3 == 0x74) {
              pcVar15 = "_Sat unsigned short _Fract";
              goto LAB_0101dc70;
            }
            if (bVar3 != 0x73) {
              return (Node *)0x0;
            }
            pcVar15 = "_Sat short _Fract";
            goto LAB_0101dbe0;
          }
          if (bVar3 != 0x69) {
            if (bVar3 != 0x6a) {
              if (bVar3 != 0x6c) {
                return (Node *)0x0;
              }
              pcVar15 = "_Sat long _Fract";
              goto LAB_0101dad0;
            }
            pcVar15 = "_Sat unsigned _Fract";
            goto LAB_0101db50;
          }
          pcVar15 = "_Sat _Fract";
          goto LAB_0101da0c;
        }
      }
      else {
        if (pcVar15[3] != 'A') {
          return (Node *)0x0;
        }
                    /* Unresolved local var: char c@[???] */
        if (2 < uVar4) {
          bVar3 = pcVar15[4];
          this->First = pcVar15 + 5;
          if (0x6c < bVar3) {
            if (bVar3 == 0x6d) {
              pcVar15 = "_Sat unsigned long _Accum";
LAB_0101dc28:
              pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[26]>
                                 (this,(char (*) [26])pcVar15);
              return pNVar9;
            }
            if (bVar3 == 0x74) {
              pcVar15 = "_Sat unsigned short _Accum";
LAB_0101dc70:
              pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[27]>
                                 (this,(char (*) [27])pcVar15);
              return pNVar9;
            }
            if (bVar3 != 0x73) {
              return (Node *)0x0;
            }
            pcVar15 = "_Sat short _Accum";
LAB_0101dbe0:
            pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[18]>
                               (this,(char (*) [18])pcVar15);
            return pNVar9;
          }
          if (bVar3 != 0x69) {
            if (bVar3 != 0x6a) {
              if (bVar3 != 0x6c) {
                return (Node *)0x0;
              }
              pcVar15 = "_Sat long _Accum";
LAB_0101dad0:
              pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[17]>
                                 (this,(char (*) [17])pcVar15);
              return pNVar9;
            }
            pcVar15 = "_Sat unsigned _Accum";
            goto LAB_0101db50;
          }
          pcVar15 = "_Sat _Accum";
LAB_0101da0c:
          pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[12]>
                             (this,(char (*) [12])pcVar15);
          return pNVar9;
        }
      }
      pcVar15 = pcVar15 + 5;
      goto LAB_0101d918;
    case 'T':
    case 't':
      pNVar9 = parseDecltype(this);
      goto joined_r0x0101d5f8;
    case 'a':
      pcVar10 = "auto";
      goto LAB_0101d890;
    case 'c':
      pcVar10 = "decltype(auto)";
      goto LAB_0101d8bc;
    case 'd':
      pcVar10 = "decimal64";
      goto LAB_0101d92c;
    case 'e':
      this->First = pcVar15 + 2;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[11]>
                         (this,(char (*) [11])"decimal128");
      return pNVar9;
    case 'f':
      pcVar10 = "decimal32";
LAB_0101d92c:
      this->First = pcVar15 + 2;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[10]>
                         (this,(char (*) [10])pcVar10);
      return pNVar9;
    case 'h':
      pcVar10 = "half";
LAB_0101d890:
      this->First = pcVar15 + 2;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[5]>
                         (this,(char (*) [5])pcVar10);
      return pNVar9;
    case 'i':
      pcVar10 = "char32_t";
      goto LAB_0101d958;
    case 'n':
      pcVar10 = "std::nullptr_t";
LAB_0101d8bc:
      this->First = pcVar15 + 2;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                         (this,(char (*) [15])pcVar10);
      return pNVar9;
    case 'p':
                    /* Unresolved local var: Node * Child@[DW_OP_breg31(sp): +16] */
      this->First = pcVar15 + 2;
      pNVar9 = parseType(this);
      local_50.__data_ = (value_type *)pNVar9;
      if (pNVar9 == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::ParameterPackExpansion,_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,(Node **)&local_50);
      break;
    case 's':
      pcVar10 = "char16_t";
LAB_0101d958:
      this->First = pcVar15 + 2;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[9]>
                         (this,(char (*) [9])pcVar10);
      return pNVar9;
    case 'u':
      this->First = pcVar15 + 2;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[8]>
                         (this,(char (*) [8])"char8_t");
      return pNVar9;
    case 'v':
      pNVar9 = parseVectorType(this);
      goto joined_r0x0101d5f8;
    }
    goto LAB_0101d038;
  case 'F':
    goto switchD_0101c67c_caseD_46;
  case 'G':
                    /* Unresolved local var: Node * P@[DW_OP_breg31(sp): +16] */
    this->First = pcVar15 + 1;
    pNVar9 = parseType(this);
    local_50.__data_ = (value_type *)pNVar9;
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_const_char_(&)[11]>
                       (this,(Node **)&local_50,in_x2);
    goto LAB_0101d038;
  case 'K':
  case 'V':
  case 'r':
                    /* Unresolved local var: uint AfterQuals@[???] */
    uVar18 = (ulong)(cVar2 == 'r');
    if (uVar18 < uVar4) {
      uVar17 = 1;
      if (cVar2 == 'r') {
        uVar17 = 2;
      }
      if (pcVar15[uVar18] != 'V') {
        uVar17 = (uint)(cVar2 == 'r');
      }
      uVar18 = (ulong)uVar17;
    }
    if (uVar18 < uVar4) {
      uVar17 = (uint)uVar18;
      if (pcVar15[uVar18] == 'K') {
        uVar17 = uVar17 + 1;
      }
      uVar18 = (ulong)uVar17;
    }
    if ((uVar4 <= uVar18) ||
       ((pcVar15[uVar18] != 'F' &&
        ((((pcVar15[uVar18] != 'D' || (uVar4 <= uVar18 + 1)) ||
          (0x29 < (byte)pcVar15[uVar18 + 1] - 0x4f)) ||
         ((1L << ((ulong)((byte)pcVar15[uVar18 + 1] - 0x4f) & 0x3f) & 0x30100000001U) == 0))))))
    goto switchD_0101c67c_caseD_55;
    goto switchD_0101c67c_caseD_46;
  case 'M':
                    /* Unresolved local var: Node * ClassType@[DW_OP_breg31(sp): +16]
                       Unresolved local var: Node * MemberType@[???] */
    this->First = pcVar15 + 1;
    pNVar8 = parseType(this);
    local_50.__data_ = (value_type *)pNVar8;
    pNVar9 = (Node *)0x0;
    if (pNVar8 != (Node *)0x0) {
      local_28 = parseType(this);
      pNVar9 = (Node *)0x0;
      if (local_28 != (Node *)0x0) {
        pNVar9 = make<(anonymous_namespace)::itanium_demangle::PointerToMemberType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (this,(Node **)&local_50,&local_28);
      }
    }
    goto joined_r0x0101d5f8;
  case 'O':
                    /* Unresolved local var: Node * Ref@[DW_OP_breg31(sp): +16] */
    this->First = pcVar15 + 1;
    pNVar9 = parseType(this);
    local_50.__data_ = (value_type *)pNVar9;
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_28 = (Node *)CONCAT44(local_28._4_4_,1);
    goto LAB_0101d31c;
  case 'P':
                    /* Unresolved local var: Node * Ptr@[DW_OP_breg31(sp): +16] */
    this->First = pcVar15 + 1;
    pNVar9 = parseType(this);
    local_50.__data_ = (value_type *)pNVar9;
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::PointerType,_(anonymous_namespace)::itanium_demangle::Node_*&>
                       (this,(Node **)&local_50);
    goto LAB_0101d038;
  case 'R':
                    /* Unresolved local var: Node * Ref@[DW_OP_breg31(sp): +16] */
    this->First = pcVar15 + 1;
    pNVar9 = parseType(this);
    local_50.__data_ = (value_type *)pNVar9;
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_28 = (Node *)((ulong)local_28 & 0xffffffff00000000);
LAB_0101d31c:
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::ReferenceType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::ReferenceKind>
                       (this,(Node **)&local_50,(ReferenceKind *)&local_28);
    goto LAB_0101d038;
  case 'S':
    if ((1 < uVar4) && (pcVar15[1] == 't')) goto switchD_0101c67c_caseD_42;
                    /* Unresolved local var: bool IsSubst@[???] */
    local_28 = (Node *)((ulong)local_28 & 0xffffffffffffff00);
    pNVar9 = parseUnscopedName(this,(NameState *)0x0,(bool *)&local_28);
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_58 = pNVar9;
    if ((this->Last == this->First) || (*this->First != 'I')) {
      if (((ulong)local_28 & 1) != 0) {
        return pNVar9;
      }
    }
    else {
      if (((char)local_28 != '\0') && ((this->TryToParseTemplateArgs & 1U) == 0)) {
        return pNVar9;
      }
                    /* Unresolved local var: Node * TA@[DW_OP_breg31(sp): +16] */
      if (((ulong)local_28 & 1) == 0) {
        PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32UL>::push_back
                  (&this->Subs,&local_58);
      }
      pNVar9 = parseTemplateArgs(this,false);
      local_50.__data_ = (value_type *)pNVar9;
      if (pNVar9 == (Node *)0x0) {
        return (Node *)0x0;
      }
LAB_0101d54c:
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameWithTemplateArgs,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,&local_58,(Node **)&local_50);
    }
    goto LAB_0101d038;
  case 'T':
    if (((1 < uVar4) && ((byte)pcVar15[1] - 0x65 < 0x11)) &&
       ((1 << (ulong)((byte)pcVar15[1] - 0x65 & 0x1f) & 0x14001U) != 0))
    goto switchD_0101c67c_caseD_42;
    pNVar9 = parseTemplateParam(this);
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_58 = pNVar9;
    if (((this->TryToParseTemplateArgs == true) && (this->Last != this->First)) &&
       (*this->First == 'I')) {
                    /* Unresolved local var: Node * TA@[DW_OP_breg31(sp): +16] */
      PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32UL>::push_back
                (&this->Subs,&local_58);
      pNVar9 = parseTemplateArgs(this,false);
      local_50.__data_ = (value_type *)pNVar9;
      if (pNVar9 == (Node *)0x0) {
        return (Node *)0x0;
      }
      goto LAB_0101d54c;
    }
    goto LAB_0101d038;
  case 'U':
switchD_0101c67c_caseD_55:
    pNVar9 = parseQualifiedType(this);
joined_r0x0101d5f8:
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    goto LAB_0101d038;
  case 'a':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) {
LAB_0101dc8c:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "signed char";
    goto LAB_0101d43c;
  case 'b':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "bool";
    goto LAB_0101d4b8;
  case 'c':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "char";
    goto LAB_0101d4b8;
  case 'd':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "double";
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    uVar13 = 6;
    break;
  case 'e':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "long double";
LAB_0101d43c:
    *(ushort *)&pNVar9->field_0x9 = uVar11 & 0xf000 | 0x540;
    uVar13 = 0xb;
    break;
  case 'f':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "float";
    goto LAB_0101cf00;
  case 'g':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "__float128";
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    uVar13 = 10;
    break;
  case 'h':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "unsigned char";
    goto LAB_0101d164;
  case 'i':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "int";
    goto LAB_0101cdf4;
  case 'j':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "unsigned int";
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    uVar13 = 0xc;
    break;
  case 'l':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "long";
    goto LAB_0101d4b8;
  case 'm':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "unsigned long";
LAB_0101d164:
    *(ushort *)&pNVar9->field_0x9 = uVar11 & 0xf000 | 0x540;
    uVar13 = 0xd;
    break;
  case 'n':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    *(char **)((long)&pBVar7[2].Next + sVar12) = "__int128";
    *(undefined8 *)((long)&pBVar7[2].Current + sVar12) = 8;
    return pNVar9;
  case 'o':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "unsigned __int128";
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    uVar13 = 0x11;
    break;
  case 's':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "short";
LAB_0101cf00:
    *(ushort *)&pNVar9->field_0x9 = uVar11 & 0xf000 | 0x540;
    uVar13 = 5;
    break;
  case 't':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "unsigned short";
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    uVar13 = 0xe;
    break;
  case 'u':
                    /* Unresolved local var: string_view Res@[???] */
    pbVar16 = (byte *)(pcVar15 + 1);
                    /* Unresolved local var: size_t Int@[???]
                       Unresolved local var: string_view R@[???] */
    this->First = (char *)pbVar16;
    if ((pbVar1 == pbVar16) || (*pbVar16 - 0x3a < 0xfffffff6)) {
      return (Node *)0x0;
    }
    local_50.__size_ = 0;
    lVar5 = 0;
    do {
      lVar20 = lVar5;
      uVar19 = local_50.__size_;
      local_50.__data_ = (value_type *)(pcVar15 + lVar20 + 2);
      this->First = (char *)local_50.__data_;
      uVar18 = (ulong)(byte)pcVar15[lVar20 + 1];
      local_50.__size_ = (uVar18 + uVar19 * 10) - 0x30;
      if (local_50.__data_ == pbVar1) break;
      lVar5 = lVar20 + 1;
    } while (*local_50.__data_ - 0x30 < 10);
    if ((uVar4 - lVar20) - 2 < local_50.__size_) {
      return (Node *)0x0;
    }
    pbVar16 = (byte *)(pcVar15 + uVar18 + uVar19 * 10 + lVar20 + -0x2e);
    this->First = (char *)pbVar16;
    if (local_50.__size_ == 0) {
      return (Node *)0x0;
    }
    if ((pbVar16 == pbVar1) || (*pbVar16 != 0x49)) {
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&>
                         (this,&local_50);
    }
    else {
                    /* Unresolved local var: Node * BaseType@[???] */
      this->First = pcVar15 + uVar18 + uVar19 * 10 + lVar20 + -0x2d;
      local_28 = parseType(this);
      if (local_28 == (Node *)0x0) {
        return (Node *)0x0;
      }
      pcVar15 = this->First;
      if (pcVar15 == this->Last) {
        return (Node *)0x0;
      }
      if (*pcVar15 != 'E') {
        return (Node *)0x0;
      }
      this->First = pcVar15 + 1;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::TransformedType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,&local_50,&local_28);
    }
LAB_0101d038:
    ppNVar14 = (this->Subs).Last;
    if (ppNVar14 == (this->Subs).Cap) {
      __src = (this->Subs).First;
      __n = (long)ppNVar14 - (long)__src;
                    /* Unresolved local var: size_t S@[???] */
      if (__src == (this->Subs).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
        __dest = malloc(__n * 2);
        if (__dest == (Node **)0x0) goto LAB_0101dc90;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg20(x20): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg20(x20): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value] */
        memmove(__dest,__src,__n);
        (this->Subs).First = __dest;
      }
      else {
        __dest = realloc(__src,__n * 2);
        (this->Subs).First = __dest;
        if (__dest == (Node **)0x0) {
LAB_0101dc90:
                    /* WARNING: Subroutine does not return */
          abort();
        }
      }
      ppNVar14 = (Node **)((long)__dest + __n);
      (this->Subs).Cap = __dest + ((long)__n >> 2);
    }
    *ppNVar14 = pNVar9;
    (this->Subs).Last = ppNVar14 + 1;
    return pNVar9;
  case 'v':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "void";
LAB_0101d4b8:
    *(ushort *)&pNVar9->field_0x9 = uVar11 & 0xf000 | 0x540;
    uVar13 = 4;
    break;
  case 'w':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "wchar_t";
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    uVar13 = 7;
    break;
  case 'x':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "long long";
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    uVar13 = 9;
    break;
  case 'y':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "unsigned long long";
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar11 & 0xf000 | 0x540;
    uVar13 = 0x12;
    break;
  case 'z':
    pBVar21 = (this->ASTAllocator).Alloc.BlockList;
    this->First = pcVar15 + 1;
    sVar12 = pBVar21->Current;
    pBVar7 = pBVar21;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_0101dc8c;
      sVar12 = 0;
      pBVar7->Next = pBVar21;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar9 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01049028;
    uVar11 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
    pcVar15 = "...";
LAB_0101cdf4:
    *(ushort *)&pNVar9->field_0x9 = uVar11 & 0xf000 | 0x540;
    uVar13 = 3;
  }
  pNVar9[1]._vptr_Node = (_func_int **)pcVar15;
  *(undefined8 *)&pNVar9[1].K = uVar13;
switchD_0101d0e8_caseD_43:
  return pNVar9;
switchD_0101c67c_caseD_46:
  pNVar9 = parseFunctionType(this);
  goto joined_r0x0101d5f8;
}

