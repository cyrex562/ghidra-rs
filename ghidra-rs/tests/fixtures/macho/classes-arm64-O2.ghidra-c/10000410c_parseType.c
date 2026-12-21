
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseType() */

Node * __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::parseType(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
            *this)

{
  char *pcVar1;
  char cVar2;
  byte bVar3;
  ulong uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  int iVar7;
  undefined8 *puVar8;
  Node *pNVar9;
  void *pvVar10;
  long lVar11;
  char *pcVar12;
  long *plVar13;
  undefined8 uVar14;
  Node *pNVar15;
  uint uVar16;
  ulong uVar17;
  long lVar18;
  long lVar19;
  size_t sVar20;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
  *pAVar21;
  bool local_61;
  Node *local_60;
  undefined1 local_58 [16];
  Node *local_48;
  
  local_60 = (Node *)0x0;
  pcVar12 = *(char **)this;
  pNVar9 = *(Node **)(this + 8);
  uVar4 = (long)pNVar9 - (long)pcVar12;
  if (uVar4 == 0) {
switchD_10000415c_caseD_42:
    pNVar9 = (Node *)parseClassEnumType(this);
    goto LAB_100004b1c;
  }
  cVar2 = *pcVar12;
  switch(cVar2) {
  case 'A':
    pNVar15 = (Node *)(pcVar12 + 1);
    *(Node **)this = pNVar15;
    local_48 = (Node *)0x0;
    if (pNVar9 == pNVar15) {
      if (((byte)PTR___DefaultRuneLocale_100028098[0x3d] >> 2 & 1) == 0) goto LAB_100005080;
LAB_1000050b0:
      local_58 = parseNumber(this,false);
      local_48 = make<(anonymous_namespace)::itanium_demangle::NameType,std::basic_string_view<char,std::char_traits<char>>>
                           (this,local_58);
      pcVar1 = *(char **)this;
      if (pcVar1 == *(char **)(this + 8)) {
        return (Node *)0x0;
      }
      pcVar12 = pcVar1 + 1;
      if (*pcVar1 != '_') {
        return (Node *)0x0;
      }
LAB_1000050e8:
      *(char **)this = pcVar12;
    }
    else {
      if (-1 < (long)(char)*pNVar15) {
        if ((*(uint *)(PTR___DefaultRuneLocale_100028098 + (long)(char)*pNVar15 * 4 + 0x3c) >> 10 &
            1) != 0) goto LAB_1000050b0;
        if (*pNVar15 == (Node)0x5f) {
          pcVar12 = pcVar12 + 2;
          goto LAB_1000050e8;
        }
      }
LAB_100005080:
      pNVar15 = (Node *)parseExpr();
      pNVar9 = (Node *)0x0;
      if (pNVar15 == (Node *)0x0) goto LAB_100004b1c;
      pcVar12 = *(char **)this;
      if ((pcVar12 == *(char **)(this + 8)) || (*pcVar12 != '_')) {
        return (Node *)0x0;
      }
      *(char **)this = pcVar12 + 1;
      local_48 = pNVar15;
    }
    pNVar15 = (Node *)parseType(this);
    pNVar9 = (Node *)0x0;
    local_58._0_8_ = pNVar15;
    if (pNVar15 != (Node *)0x0) {
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::ArrayType,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                         (this,(Node **)local_58,&local_48);
      goto joined_r0x000100005178;
    }
    goto LAB_100004b1c;
  default:
    goto switchD_10000415c_caseD_42;
  case 'C':
    *(char **)this = pcVar12 + 1;
    local_58._0_8_ = parseType(this);
    if ((Node *)local_58._0_8_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,(anonymous_namespace)::itanium_demangle::Node*&,char_const(&)[9]>
                       ((Node **)this,local_58);
    goto LAB_100004b20;
  case 'D':
    if (uVar4 < 2) {
      return (Node *)0x0;
    }
    cVar2 = pcVar12[1];
    switch(cVar2) {
    case 'A':
      if (uVar4 == 2) {
LAB_100005424:
        *(char **)this = pcVar12 + 3;
        return (Node *)0x0;
      }
      bVar3 = pcVar12[2];
      *(char **)this = pcVar12 + 3;
      if (0x6c < bVar3) {
        if (bVar3 == 0x6d) {
          pcVar12 = "unsigned long _Accum";
LAB_1000056e4:
          pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[21]>
                             (this,pcVar12);
          return pNVar9;
        }
        if (bVar3 == 0x74) {
          pcVar12 = "unsigned short _Accum";
LAB_100005714:
          pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[22]>
                             (this,pcVar12);
          return pNVar9;
        }
        if (bVar3 != 0x73) {
          return (Node *)0x0;
        }
        pcVar12 = "short _Accum";
LAB_100005600:
        pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[13]>
                           (this,pcVar12);
        return pNVar9;
      }
      if (bVar3 == 0x69) {
        pcVar12 = "_Accum";
LAB_1000056c0:
        pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[7]>
                           (this,pcVar12);
        return pNVar9;
      }
      if (bVar3 != 0x6a) {
        if (bVar3 != 0x6c) {
          return (Node *)0x0;
        }
        pcVar12 = "long _Accum";
        goto LAB_100005598;
      }
      pcVar12 = "unsigned _Accum";
      break;
    case 'B':
    case 'U':
      local_61 = cVar2 == 'B';
      pNVar15 = (Node *)(pcVar12 + 2);
      *(Node **)this = pNVar15;
      if (pNVar9 == pNVar15) {
        lVar11 = 0;
LAB_100005490:
        if ((*(uint *)(PTR___DefaultRuneLocale_100028098 + lVar11 * 4 + 0x3c) >> 10 & 1) == 0)
        goto LAB_1000054a4;
        local_58 = parseNumber(this,false);
        local_48 = make<(anonymous_namespace)::itanium_demangle::NameType,std::basic_string_view<char,std::char_traits<char>>>
                             (this,local_58);
      }
      else {
        lVar11 = (long)(char)*pNVar15;
        if (-1 < lVar11) goto LAB_100005490;
LAB_1000054a4:
        local_48 = (Node *)parseExpr();
        if (local_48 == (Node *)0x0) {
          return (Node *)0x0;
        }
      }
      pcVar12 = *(char **)this;
      if ((pcVar12 == *(char **)(this + 8)) || (*pcVar12 != '_')) {
        return (Node *)0x0;
      }
      *(char **)this = pcVar12 + 1;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::BitIntType,(anonymous_namespace)::itanium_demangle::Node*&,bool&>
                         (this,&local_48,&local_61);
      goto LAB_100004b20;
    default:
      return (Node *)0x0;
    case 'F':
      *(char **)this = pcVar12 + 2;
      iVar7 = consumeIf(this,"16b",3);
      if (iVar7 == 0) {
        local_58 = parseNumber(this,false);
        pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,std::basic_string_view<char,std::char_traits<char>>>
                           (this,local_58);
        pcVar12 = *(char **)this;
        if (pcVar12 == *(char **)(this + 8)) {
          return (Node *)0x0;
        }
        if (*pcVar12 == '_') {
          *(char **)this = pcVar12 + 1;
          local_58._0_8_ = pNVar9;
          pNVar9 = make<(anonymous_namespace)::itanium_demangle::BinaryFPType,(anonymous_namespace)::itanium_demangle::Node*&>
                             (this,(Node **)local_58);
          return pNVar9;
        }
        return (Node *)0x0;
      }
      pcVar12 = "std::bfloat16_t";
      break;
    case 'K':
    case 'k':
      local_58._0_8_ = " auto";
      if (cVar2 != 'k') {
        local_58._0_8_ = " decltype(auto)";
      }
      local_58._8_8_ = 5;
      if (cVar2 != 'k') {
        local_58._8_8_ = 0xf;
      }
      *(char **)this = pcVar12 + 2;
      local_48 = (Node *)parseName(this,(NameState *)0x0);
      if (local_48 == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,(anonymous_namespace)::itanium_demangle::Node*&,std::basic_string_view<char,std::char_traits<char>>&>
                         (this,&local_48,local_58);
      return pNVar9;
    case 'O':
    case 'o':
    case 'w':
    case 'x':
      goto switchD_10000415c_caseD_46;
    case 'R':
      if (uVar4 == 2) goto LAB_100005424;
      bVar3 = pcVar12[2];
      *(char **)this = pcVar12 + 3;
      if (0x6c < bVar3) {
        if (bVar3 == 0x6d) {
          pcVar12 = "unsigned long _Fract";
          goto LAB_1000056e4;
        }
        if (bVar3 == 0x74) {
          pcVar12 = "unsigned short _Fract";
          goto LAB_100005714;
        }
        if (bVar3 != 0x73) {
          return (Node *)0x0;
        }
        pcVar12 = "short _Fract";
        goto LAB_100005600;
      }
      if (bVar3 == 0x69) {
        pcVar12 = "_Fract";
        goto LAB_1000056c0;
      }
      if (bVar3 != 0x6a) {
        if (bVar3 != 0x6c) {
          return (Node *)0x0;
        }
        pcVar12 = "long _Fract";
        goto LAB_100005598;
      }
      pcVar12 = "unsigned _Fract";
      break;
    case 'S':
      pNVar15 = (Node *)(pcVar12 + 2);
      *(Node **)this = pNVar15;
      uVar4 = (long)pNVar9 - (long)pNVar15;
      if (pNVar9 == pNVar15) {
        return (Node *)0x0;
      }
      if (uVar4 < 2) {
        return (Node *)0x0;
      }
      if (*pNVar15 != (Node)0x44) {
        return (Node *)0x0;
      }
      if (pcVar12[3] == 'R') {
        if (uVar4 < 3) goto LAB_100005678;
        bVar3 = pcVar12[4];
        *(char **)this = pcVar12 + 5;
        if (0x6c < bVar3) {
          if (bVar3 == 0x6d) {
            pcVar12 = "_Sat unsigned long _Fract";
            goto LAB_1000057bc;
          }
          if (bVar3 == 0x74) {
            pcVar12 = "_Sat unsigned short _Fract";
            goto LAB_100005804;
          }
          if (bVar3 != 0x73) {
            return (Node *)0x0;
          }
          pcVar12 = "_Sat short _Fract";
          goto LAB_100005774;
        }
        if (bVar3 != 0x69) {
          if (bVar3 != 0x6a) {
            if (bVar3 != 0x6c) {
              return (Node *)0x0;
            }
            pcVar12 = "_Sat long _Fract";
            goto LAB_10000565c;
          }
          pcVar12 = "_Sat unsigned _Fract";
          goto LAB_1000056e4;
        }
        pcVar12 = "_Sat _Fract";
      }
      else {
        if (pcVar12[3] != 'A') {
          return (Node *)0x0;
        }
        if (uVar4 < 3) {
LAB_100005678:
          *(char **)this = pcVar12 + 5;
          return (Node *)0x0;
        }
        bVar3 = pcVar12[4];
        *(char **)this = pcVar12 + 5;
        if (0x6c < bVar3) {
          if (bVar3 == 0x6d) {
            pcVar12 = "_Sat unsigned long _Accum";
LAB_1000057bc:
            pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[26]>
                               (this,pcVar12);
            return pNVar9;
          }
          if (bVar3 == 0x74) {
            pcVar12 = "_Sat unsigned short _Accum";
LAB_100005804:
            pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[27]>
                               (this,pcVar12);
            return pNVar9;
          }
          if (bVar3 != 0x73) {
            return (Node *)0x0;
          }
          pcVar12 = "_Sat short _Accum";
LAB_100005774:
          pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[18]>
                             (this,pcVar12);
          return pNVar9;
        }
        if (bVar3 != 0x69) {
          if (bVar3 != 0x6a) {
            if (bVar3 != 0x6c) {
              return (Node *)0x0;
            }
            pcVar12 = "_Sat long _Accum";
LAB_10000565c:
            pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[17]>
                               (this,pcVar12);
            return pNVar9;
          }
          pcVar12 = "_Sat unsigned _Accum";
          goto LAB_1000056e4;
        }
        pcVar12 = "_Sat _Accum";
      }
LAB_100005598:
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[12]>
                         (this,pcVar12);
      return pNVar9;
    case 'T':
    case 't':
      pNVar9 = (Node *)parseDecltype(this);
      goto joined_r0x000100005178;
    case 'a':
      *(char **)this = pcVar12 + 2;
      pcVar12 = "auto";
      goto LAB_1000053a8;
    case 'c':
      *(char **)this = pcVar12 + 2;
      pcVar12 = "decltype(auto)";
      goto LAB_1000053d4;
    case 'd':
      *(char **)this = pcVar12 + 2;
      pcVar12 = "decimal64";
      goto LAB_100005444;
    case 'e':
      *(char **)this = pcVar12 + 2;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[11]>
                         (this,"decimal128");
      return pNVar9;
    case 'f':
      *(char **)this = pcVar12 + 2;
      pcVar12 = "decimal32";
LAB_100005444:
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[10]>
                         (this,pcVar12);
      return pNVar9;
    case 'h':
      *(char **)this = pcVar12 + 2;
      pcVar12 = "half";
LAB_1000053a8:
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[5]>
                         (this,pcVar12);
      return pNVar9;
    case 'i':
      *(char **)this = pcVar12 + 2;
      pcVar12 = "char32_t";
      goto LAB_100005470;
    case 'n':
      *(char **)this = pcVar12 + 2;
      pcVar12 = "std::nullptr_t";
LAB_1000053d4:
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[15]>
                         (this,pcVar12);
      return pNVar9;
    case 'p':
      *(char **)this = pcVar12 + 2;
      local_58._0_8_ = parseType(this);
      if ((Node *)local_58._0_8_ == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::ParameterPackExpansion,(anonymous_namespace)::itanium_demangle::Node*&>
                         (this,(Node **)local_58);
      goto LAB_100004b20;
    case 's':
      *(char **)this = pcVar12 + 2;
      pcVar12 = "char16_t";
LAB_100005470:
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[9]>
                         (this,pcVar12);
      return pNVar9;
    case 'u':
      *(char **)this = pcVar12 + 2;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[8]>
                         (this,"char8_t");
      return pNVar9;
    case 'v':
      pNVar9 = (Node *)parseVectorType(this);
      goto joined_r0x000100005178;
    }
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[16]>(this,pcVar12)
    ;
    return pNVar9;
  case 'F':
    goto switchD_10000415c_caseD_46;
  case 'G':
    *(char **)this = pcVar12 + 1;
    local_58._0_8_ = parseType(this);
    if ((Node *)local_58._0_8_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,(anonymous_namespace)::itanium_demangle::Node*&,char_const(&)[11]>
                       ((Node **)this,local_58);
    goto LAB_100004b20;
  case 'K':
  case 'V':
  case 'r':
    uVar17 = (ulong)(cVar2 == 'r');
    if (uVar17 < uVar4) {
      uVar16 = 1;
      if (cVar2 == 'r') {
        uVar16 = 2;
      }
      if (pcVar12[uVar17] != 'V') {
        uVar16 = (uint)(cVar2 == 'r');
      }
      uVar17 = (ulong)uVar16;
    }
    if (uVar17 < uVar4) {
      uVar16 = (uint)uVar17;
      if (pcVar12[uVar17] == 'K') {
        uVar16 = uVar16 + 1;
      }
      uVar17 = (ulong)uVar16;
    }
    if ((uVar4 <= uVar17) ||
       ((pcVar12[uVar17] != 'F' &&
        ((pcVar12[uVar17] != 'D' || uVar4 <= uVar17 + 1 ||
         (0x29 < (byte)pcVar12[uVar17 + 1] - 0x4f ||
          (1L << ((ulong)((byte)pcVar12[uVar17 + 1] - 0x4f) & 0x3f) & 0x30100000001U) == 0))))))
    goto switchD_10000415c_caseD_55;
    goto switchD_10000415c_caseD_46;
  case 'M':
    *(char **)this = pcVar12 + 1;
    local_58._0_8_ = parseType(this);
    pNVar9 = (Node *)0x0;
    if ((Node *)local_58._0_8_ != (Node *)0x0) {
      local_48 = (Node *)parseType(this);
      pNVar9 = (Node *)0x0;
      if (local_48 != (Node *)0x0) {
        pNVar9 = make<(anonymous_namespace)::itanium_demangle::PointerToMemberType,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                           (this,(Node **)local_58,&local_48);
        goto joined_r0x000100005178;
      }
    }
LAB_100004b1c:
joined_r0x000100005178:
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    goto LAB_100004b20;
  case 'O':
    *(char **)this = pcVar12 + 1;
    local_58._0_8_ = parseType(this);
    if ((Node *)local_58._0_8_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_48 = (Node *)CONCAT44(local_48._4_4_,1);
    goto LAB_100004e2c;
  case 'P':
    *(char **)this = pcVar12 + 1;
    local_58._0_8_ = parseType(this);
    if ((Node *)local_58._0_8_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::PointerType,(anonymous_namespace)::itanium_demangle::Node*&>
                       (this,(Node **)local_58);
    goto LAB_100004b20;
  case 'R':
    *(char **)this = pcVar12 + 1;
    local_58._0_8_ = parseType(this);
    if ((Node *)local_58._0_8_ == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_48 = (Node *)((ulong)local_48 & 0xffffffff00000000);
LAB_100004e2c:
    pNVar9 = make<(anonymous_namespace)::itanium_demangle::ReferenceType,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::ReferenceKind>
                       (this,(Node **)local_58,(ReferenceKind *)&local_48);
    goto LAB_100004b20;
  case 'S':
    if ((1 < uVar4) && (pcVar12[1] == 't')) goto switchD_10000415c_caseD_42;
    local_48 = (Node *)((ulong)local_48 & 0xffffffffffffff00);
    pNVar9 = (Node *)parseUnscopedName(this,(NameState *)0x0,(bool *)&local_48);
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_60 = pNVar9;
    if ((*(char **)(this + 8) == *(char **)this) || (**(char **)this != 'I')) {
      if (((ulong)local_48 & 1) != 0) {
        return pNVar9;
      }
    }
    else {
      if ((local_48._0_1_ != (ReferenceKind)0x0) && (((byte)this[0x308] & 1) == 0)) {
        return pNVar9;
      }
      if (((ulong)local_48 & 1) == 0) {
        PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul>::push_back
                  ((PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> *)
                   (this + 0x128),&local_60);
      }
      local_58._0_8_ = parseTemplateArgs(this,false);
      if ((Node *)local_58._0_8_ == (Node *)0x0) {
        return (Node *)0x0;
      }
LAB_10000505c:
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameWithTemplateArgs,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                         (this,&local_60,(Node **)local_58);
    }
    goto LAB_100004b20;
  case 'T':
    if ((1 < uVar4) &&
       ((byte)pcVar12[1] - 0x65 < 0x11 &&
        (1 << (ulong)((byte)pcVar12[1] - 0x65 & 0x1f) & 0x14001U) != 0))
    goto switchD_10000415c_caseD_42;
    pNVar9 = (Node *)parseTemplateParam(this);
    auVar6._8_8_ = local_58._8_8_;
    auVar6._0_8_ = local_58._0_8_;
    auVar5._8_8_ = local_58._8_8_;
    auVar5._0_8_ = local_58._0_8_;
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    local_60 = pNVar9;
    if (((this[0x308] ==
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
           )0x1) && (local_58 = auVar5, *(char **)(this + 8) != *(char **)this)) &&
       (local_58 = auVar6, **(char **)this == 'I')) {
      PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul>::push_back
                ((PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> *)
                 (this + 0x128),&local_60);
      local_58._0_8_ = parseTemplateArgs(this,false);
      if ((Node *)local_58._0_8_ == (Node *)0x0) {
        return (Node *)0x0;
      }
      goto LAB_10000505c;
    }
    goto LAB_100004b20;
  case 'U':
switchD_10000415c_caseD_55:
    pNVar9 = (Node *)parseQualifiedType(this);
    goto joined_r0x000100005178;
  case 'a':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) {
LAB_100005820:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "signed char";
    uVar14 = 0xb;
    break;
  case 'b':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "bool";
    goto LAB_100004fd4;
  case 'c':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "char";
    goto LAB_100004fd4;
  case 'd':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "double";
    uVar14 = 6;
    break;
  case 'e':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "long double";
    uVar14 = 0xb;
    break;
  case 'f':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "float";
    uVar14 = 5;
    break;
  case 'g':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "__float128";
    uVar14 = 10;
    break;
  case 'h':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "unsigned char";
    uVar14 = 0xd;
    break;
  case 'i':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "int";
    uVar14 = 3;
    break;
  case 'j':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "unsigned int";
    uVar14 = 0xc;
    break;
  case 'l':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "long";
    goto LAB_100004fd4;
  case 'm':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "unsigned long";
    uVar14 = 0xd;
    break;
  case 'n':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    *(char **)((long)puVar8 + lVar11 + 0x20) = "__int128";
    *(undefined8 *)((long)puVar8 + lVar11 + 0x28) = 8;
    return pNVar9;
  case 'o':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "unsigned __int128";
    uVar14 = 0x11;
    break;
  case 's':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "short";
    uVar14 = 5;
    break;
  case 't':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "unsigned short";
    uVar14 = 0xe;
    break;
  case 'u':
    pNVar15 = (Node *)(pcVar12 + 1);
    *(Node **)this = pNVar15;
    if (pNVar9 == pNVar15) {
      return (Node *)0x0;
    }
    if ((byte)*pNVar15 - 0x3a < 0xfffffff6) {
      return (Node *)0x0;
    }
    local_58._8_8_ = 0;
    lVar11 = 0;
    do {
      lVar19 = lVar11;
      uVar17 = local_58._8_8_;
      local_58._0_8_ = pcVar12 + lVar19 + 2;
      *(undefined8 *)this = local_58._0_8_;
      lVar18 = (long)pcVar12[lVar19 + 1];
      local_58._8_8_ = (lVar18 + uVar17 * 10) - 0x30;
      if ((Node *)local_58._0_8_ == pNVar9) break;
      lVar11 = lVar19 + 1;
    } while ((byte)*(Node *)local_58._0_8_ - 0x30 < 10);
    if ((uVar4 - lVar19) - 2 < (ulong)local_58._8_8_) {
      return (Node *)0x0;
    }
    pNVar15 = (Node *)(pcVar12 + lVar18 + uVar17 * 10 + lVar19 + -0x2e);
    *(Node **)this = pNVar15;
    if (local_58._8_8_ == 0) {
      return (Node *)0x0;
    }
    if ((pNVar15 == pNVar9) || (*pNVar15 != (Node)0x49)) {
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::NameType,std::basic_string_view<char,std::char_traits<char>>&>
                         (this,local_58);
    }
    else {
      *(char **)this = pcVar12 + lVar18 + uVar17 * 10 + lVar19 + -0x2d;
      local_48 = (Node *)parseType(this);
      if (local_48 == (Node *)0x0) {
        return (Node *)0x0;
      }
      pcVar12 = *(char **)this;
      if (pcVar12 == *(char **)(this + 8)) {
        return (Node *)0x0;
      }
      if (*pcVar12 != 'E') {
        return (Node *)0x0;
      }
      *(char **)this = pcVar12 + 1;
      pNVar9 = make<(anonymous_namespace)::itanium_demangle::TransformedType,std::basic_string_view<char,std::char_traits<char>>&,(anonymous_namespace)::itanium_demangle::Node*&>
                         (this,local_58,&local_48);
    }
LAB_100004b20:
    plVar13 = *(long **)(this + 0x130);
    if (plVar13 == *(long **)(this + 0x138)) {
      pAVar21 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                  **)(this + 0x128);
      sVar20 = (long)plVar13 - (long)pAVar21;
      if (pAVar21 == this + 0x140) {
        pvVar10 = _malloc(sVar20 * 2);
        if (pvVar10 == (void *)0x0) goto LAB_100005824;
        _memmove(pvVar10,pAVar21,sVar20);
        *(void **)(this + 0x128) = pvVar10;
      }
      else {
        pvVar10 = _realloc(pAVar21,sVar20 * 2);
        *(void **)(this + 0x128) = pvVar10;
        if (pvVar10 == (void *)0x0) {
LAB_100005824:
                    /* WARNING: Subroutine does not return */
          _abort();
        }
      }
      plVar13 = (long *)((long)pvVar10 + sVar20);
      *(void **)(this + 0x138) = (void *)((long)pvVar10 + ((long)sVar20 >> 2) * 8);
    }
    *plVar13 = (long)pNVar9;
    *(long **)(this + 0x130) = plVar13 + 1;
    return pNVar9;
  case 'v':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "void";
LAB_100004fd4:
    uVar14 = 4;
    break;
  case 'w':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "wchar_t";
    uVar14 = 7;
    break;
  case 'x':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "long long";
    uVar14 = 9;
    break;
  case 'y':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "unsigned long long";
    uVar14 = 0x12;
    break;
  case 'z':
    *(char **)this = pcVar12 + 1;
    pvVar10 = *(void **)(this + 0x1328);
    lVar11 = *(long *)((long)pvVar10 + 8);
    puVar8 = pvVar10;
    if (lVar11 - 0xfd0U < 0xfffffffffffff00f || lVar11 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_100005820;
      lVar11 = 0;
      *puVar8 = pvVar10;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar11 + 0x20;
    pNVar9 = (Node *)((long)puVar8 + lVar11 + 0x10);
    *(undefined ***)pNVar9 = &PTR_hasRHSComponentSlow_10002c3d8;
    *(undefined1 *)((long)puVar8 + lVar11 + 0x18) = 8;
    *(ushort *)((long)puVar8 + lVar11 + 0x19) =
         *(ushort *)((long)puVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    pcVar12 = "...";
    uVar14 = 3;
  }
  *(char **)(pNVar9 + 0x10) = pcVar12;
  *(undefined8 *)(pNVar9 + 0x18) = uVar14;
  return pNVar9;
switchD_10000415c_caseD_46:
  pNVar9 = (Node *)parseFunctionType(this);
  goto joined_r0x000100005178;
}

