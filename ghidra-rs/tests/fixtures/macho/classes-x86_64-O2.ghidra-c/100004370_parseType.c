
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseType() */

Node * __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::parseType(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
            *this)

{
  short *psVar1;
  char cVar2;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
  *pAVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  uint uVar8;
  ulong uVar9;
  long *plVar10;
  Node *pNVar11;
  void *pvVar12;
  long lVar13;
  Node *pNVar14;
  ulong uVar15;
  char *pcVar16;
  ulong uVar17;
  size_t sVar18;
  long *plVar19;
  Node *local_50;
  bool local_41;
  undefined1 local_40 [16];
  Node *local_30;
  
  local_50 = (Node *)0x0;
  pcVar16 = *(char **)this;
  pNVar11 = *(Node **)(this + 8);
  uVar15 = (long)pNVar11 - (long)pcVar16;
  if (uVar15 == 0) {
switchD_1000043ba_caseD_42:
    pNVar11 = (Node *)parseClassEnumType(this);
    goto LAB_100004ea5;
  }
  cVar2 = *pcVar16;
  switch(cVar2) {
  case 'A':
    pNVar14 = (Node *)(pcVar16 + 1);
    *(Node **)this = pNVar14;
    local_30 = (Node *)0x0;
    if (pNVar11 == pNVar14) {
      if ((PTR___DefaultRuneLocale_100022038[0x3d] & 4) == 0) goto LAB_1000054d8;
LAB_1000054ff:
      local_40 = parseNumber(this,false);
      local_30 = make<(anonymous_namespace)::itanium_demangle::NameType,std::basic_string_view<char,std::char_traits<char>>>
                           (this,(basic_string_view *)local_40);
      pcVar16 = *(char **)this;
      if ((pcVar16 == *(char **)(this + 8)) || (*pcVar16 != '_')) goto LAB_10000555b;
      *(char **)this = pcVar16 + 1;
    }
    else {
      if (-1 < (long)(char)*pNVar14) {
        if ((PTR___DefaultRuneLocale_100022038[(long)(char)*pNVar14 * 4 + 0x3d] & 4) != 0)
        goto LAB_1000054ff;
        if (*pNVar14 == (Node)0x5f) {
          *(char **)this = pcVar16 + 2;
          goto LAB_100005535;
        }
      }
LAB_1000054d8:
      pNVar11 = (Node *)parseExpr(this);
      auVar5._8_8_ = local_40._8_8_;
      auVar5._0_8_ = local_40._0_8_;
      auVar4._8_8_ = local_40._8_8_;
      auVar4._0_8_ = local_40._0_8_;
      if (((pNVar11 == (Node *)0x0) ||
          (pcVar16 = *(char **)this, local_40 = auVar4, pcVar16 == *(char **)(this + 8))) ||
         (local_40 = auVar5, *pcVar16 != '_')) goto LAB_10000555b;
      *(char **)this = pcVar16 + 1;
      local_30 = pNVar11;
    }
LAB_100005535:
    pNVar11 = (Node *)parseType(this);
    local_40._0_8_ = pNVar11;
    if (pNVar11 != (Node *)0x0) {
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::ArrayType,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                          (this,(Node **)local_40,&local_30);
      goto LAB_100004ea5;
    }
    goto LAB_10000555b;
  default:
    goto switchD_1000043ba_caseD_42;
  case 'C':
    *(char **)this = pcVar16 + 1;
    local_40._0_8_ = parseType(this);
    if ((Node *)local_40._0_8_ == (Node *)0x0) goto switchD_1000056fe_default;
    pNVar11 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,(anonymous_namespace)::itanium_demangle::Node*&,char_const(&)[9]>
                        ((Node **)this,local_40);
    goto LAB_100004eae;
  case 'D':
    if (uVar15 < 2) goto switchD_1000056fe_default;
    cVar2 = pcVar16[1];
    pNVar14 = (Node *)0x0;
    switch(cVar2) {
    case 'A':
      if (uVar15 != 2) {
        cVar2 = pcVar16[2];
        *(char **)this = pcVar16 + 3;
        switch(cVar2) {
        case 'i':
          pcVar16 = "_Accum";
LAB_100005960:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[7]>
                              (this,pcVar16);
          return pNVar11;
        case 'j':
          pcVar16 = "unsigned _Accum";
          break;
        default:
          return (Node *)0x0;
        case 'l':
          pcVar16 = "long _Accum";
LAB_100005a07:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[12]>
                              (this,pcVar16);
          return pNVar11;
        case 'm':
          pcVar16 = "unsigned long _Accum";
LAB_100005a58:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[21]>
                              (this,pcVar16);
          return pNVar11;
        case 's':
          pcVar16 = "short _Accum";
LAB_100005a73:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[13]>
                              (this,pcVar16);
          return pNVar11;
        case 't':
          pcVar16 = "unsigned short _Accum";
LAB_100005a22:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[22]>
                              (this,pcVar16);
          return pNVar11;
        }
LAB_100005a3d:
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[16]>
                            (this,pcVar16);
        return pNVar11;
      }
      goto LAB_100005868;
    case 'B':
    case 'U':
      local_41 = cVar2 == 'B';
      pNVar14 = (Node *)(pcVar16 + 2);
      *(Node **)this = pNVar14;
      if (pNVar11 == pNVar14) {
        lVar13 = 0;
LAB_1000058ba:
        if ((*(uint *)(PTR___DefaultRuneLocale_100022038 + lVar13 * 4 + 0x3c) & 0x400) == 0)
        goto LAB_1000058cb;
        local_40 = parseNumber(this,false);
        local_30 = make<(anonymous_namespace)::itanium_demangle::NameType,std::basic_string_view<char,std::char_traits<char>>>
                             (this,(basic_string_view *)local_40);
      }
      else {
        lVar13 = (long)(char)*pNVar14;
        if (-1 < lVar13) goto LAB_1000058ba;
LAB_1000058cb:
        local_30 = (Node *)parseExpr(this);
        if (local_30 == (Node *)0x0) break;
      }
      pcVar16 = *(char **)this;
      if ((pcVar16 != *(char **)(this + 8)) && (*pcVar16 == '_')) {
        *(char **)this = pcVar16 + 1;
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::BitIntType,(anonymous_namespace)::itanium_demangle::Node*&,bool&>
                            (this,&local_30,&local_41);
        goto LAB_100004eae;
      }
      break;
    default:
      goto switchD_100004f78_caseD_43;
    case 'F':
      psVar1 = (short *)(pcVar16 + 2);
      *(short **)this = psVar1;
      if ((2 < (ulong)((long)pNVar11 - (long)psVar1)) && (pcVar16[4] == 'b' && *psVar1 == 0x3631)) {
        *(char **)this = pcVar16 + 5;
        pcVar16 = "std::bfloat16_t";
        goto LAB_100005a3d;
      }
      local_40 = parseNumber(this,false);
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,std::basic_string_view<char,std::char_traits<char>>>
                          (this,(basic_string_view *)local_40);
      pcVar16 = *(char **)this;
      if ((pcVar16 != *(char **)(this + 8)) && (*pcVar16 == '_')) {
        *(char **)this = pcVar16 + 1;
        local_40._0_8_ = pNVar11;
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::BinaryFPType,(anonymous_namespace)::itanium_demangle::Node*&>
                            (this,(Node **)local_40);
        return pNVar11;
      }
      break;
    case 'K':
    case 'k':
      local_40._0_8_ = " decltype(auto)";
      if (cVar2 == 'k') {
        local_40._0_8_ = " auto";
      }
      local_40._8_8_ = 0xf;
      if (cVar2 == 'k') {
        local_40._8_8_ = 5;
      }
      *(char **)this = pcVar16 + 2;
      local_30 = (Node *)parseName(this,(NameState *)0x0);
      if (local_30 == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,(anonymous_namespace)::itanium_demangle::Node*&,std::basic_string_view<char,std::char_traits<char>>&>
                          (this,&local_30,(basic_string_view *)local_40);
      return pNVar11;
    case 'O':
    case 'o':
    case 'w':
    case 'x':
      goto switchD_1000043ba_caseD_46;
    case 'R':
      if (uVar15 != 2) {
        cVar2 = pcVar16[2];
        *(char **)this = pcVar16 + 3;
        switch(cVar2) {
        case 'i':
          pcVar16 = "_Fract";
          goto LAB_100005960;
        case 'j':
          pcVar16 = "unsigned _Fract";
          break;
        default:
          return (Node *)0x0;
        case 'l':
          pcVar16 = "long _Fract";
          goto LAB_100005a07;
        case 'm':
          pcVar16 = "unsigned long _Fract";
          goto LAB_100005a58;
        case 's':
          pcVar16 = "short _Fract";
          goto LAB_100005a73;
        case 't':
          pcVar16 = "unsigned short _Fract";
          goto LAB_100005a22;
        }
        goto LAB_100005a3d;
      }
LAB_100005868:
      pcVar16 = pcVar16 + 3;
LAB_10000586c:
      *(char **)this = pcVar16;
      break;
    case 'S':
      pNVar14 = (Node *)(pcVar16 + 2);
      *(Node **)this = pNVar14;
      uVar15 = (long)pNVar11 - (long)pNVar14;
      if (pNVar11 == pNVar14) break;
      if (uVar15 < 2) {
        return (Node *)0x0;
      }
      if (*pNVar14 != (Node)0x44) {
        return (Node *)0x0;
      }
      if (pcVar16[3] != 'R') {
        if (pcVar16[3] == 'A') {
          if (uVar15 < 3) goto LAB_1000059ca;
          cVar2 = pcVar16[4];
          *(char **)this = pcVar16 + 5;
          pNVar14 = (Node *)0x0;
          switch(cVar2) {
          case 'i':
            pcVar16 = "_Sat _Accum";
            goto LAB_100005a07;
          case 'j':
            pcVar16 = "_Sat unsigned _Accum";
            goto LAB_100005a58;
          case 'k':
          case 'n':
          case 'o':
          case 'p':
          case 'q':
          case 'r':
            goto switchD_100004f78_caseD_43;
          case 'l':
            pcVar16 = "_Sat long _Accum";
            goto LAB_100005aa0;
          case 'm':
            pcVar16 = "_Sat unsigned long _Accum";
            goto LAB_100005afd;
          case 's':
            pcVar16 = "_Sat short _Accum";
            goto LAB_100005b18;
          case 't':
            pcVar16 = "_Sat unsigned short _Accum";
            goto LAB_100005abb;
          }
        }
        break;
      }
      if (2 < uVar15) {
        cVar2 = pcVar16[4];
        *(char **)this = pcVar16 + 5;
        pNVar14 = (Node *)0x0;
        switch(cVar2) {
        case 'i':
          pcVar16 = "_Sat _Fract";
          goto LAB_100005a07;
        case 'j':
          pcVar16 = "_Sat unsigned _Fract";
          goto LAB_100005a58;
        case 'k':
        case 'n':
        case 'o':
        case 'p':
        case 'q':
        case 'r':
          goto switchD_100004f78_caseD_43;
        case 'l':
          pcVar16 = "_Sat long _Fract";
LAB_100005aa0:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[17]>
                              (this,pcVar16);
          return pNVar11;
        case 'm':
          pcVar16 = "_Sat unsigned long _Fract";
LAB_100005afd:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[26]>
                              (this,pcVar16);
          return pNVar11;
        case 's':
          pcVar16 = "_Sat short _Fract";
LAB_100005b18:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[18]>
                              (this,pcVar16);
          return pNVar11;
        case 't':
          pcVar16 = "_Sat unsigned short _Fract";
LAB_100005abb:
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[27]>
                              (this,pcVar16);
          return pNVar11;
        }
        break;
      }
LAB_1000059ca:
      pcVar16 = pcVar16 + 5;
      goto LAB_10000586c;
    case 'T':
    case 't':
      pNVar11 = (Node *)parseDecltype(this);
      goto LAB_100004ea5;
    case 'a':
      *(char **)this = pcVar16 + 2;
      pcVar16 = "auto";
      goto LAB_100005806;
    case 'c':
      *(char **)this = pcVar16 + 2;
      pcVar16 = "decltype(auto)";
      goto LAB_100005828;
    case 'd':
      *(char **)this = pcVar16 + 2;
      pcVar16 = "decimal64";
      goto LAB_100005882;
    case 'e':
      *(char **)this = pcVar16 + 2;
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[11]>
                          (this,"decimal128");
      return pNVar11;
    case 'f':
      *(char **)this = pcVar16 + 2;
      pcVar16 = "decimal32";
LAB_100005882:
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[10]>
                          (this,pcVar16);
      return pNVar11;
    case 'h':
      *(char **)this = pcVar16 + 2;
      pcVar16 = "half";
LAB_100005806:
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[5]>
                          (this,pcVar16);
      return pNVar11;
    case 'i':
      *(char **)this = pcVar16 + 2;
      pcVar16 = "char32_t";
      goto LAB_1000058a4;
    case 'n':
      *(char **)this = pcVar16 + 2;
      pcVar16 = "std::nullptr_t";
LAB_100005828:
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[15]>
                          (this,pcVar16);
      return pNVar11;
    case 'p':
      *(char **)this = pcVar16 + 2;
      local_40._0_8_ = parseType(this);
      if ((Node *)local_40._0_8_ != (Node *)0x0) {
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::ParameterPackExpansion,(anonymous_namespace)::itanium_demangle::Node*&>
                            (this,(Node **)local_40);
        goto LAB_100004eae;
      }
      break;
    case 's':
      *(char **)this = pcVar16 + 2;
      pcVar16 = "char16_t";
LAB_1000058a4:
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[9]>
                          (this,pcVar16);
      return pNVar11;
    case 'u':
      *(char **)this = pcVar16 + 2;
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[8]>
                          (this,"char8_t");
      return pNVar11;
    case 'v':
      pNVar11 = (Node *)parseVectorType(this);
      goto LAB_100004ea5;
    }
    goto switchD_1000056fe_default;
  case 'F':
    goto switchD_1000043ba_caseD_46;
  case 'G':
    *(char **)this = pcVar16 + 1;
    local_40._0_8_ = parseType(this);
    if ((Node *)local_40._0_8_ != (Node *)0x0) {
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,(anonymous_namespace)::itanium_demangle::Node*&,char_const(&)[11]>
                          ((Node **)this,local_40);
      goto LAB_100004eae;
    }
    goto switchD_1000056fe_default;
  case 'K':
  case 'V':
  case 'r':
    uVar9 = (ulong)(cVar2 == 'r');
    if ((uVar9 < uVar15) && (pcVar16[uVar9] == 'V')) {
      uVar9 = (ulong)((cVar2 == 'r') + 1);
    }
    uVar8 = (uint)uVar9;
    if (uVar9 < uVar15) {
      uVar8 = uVar8 + (pcVar16[uVar9] == 'K');
      uVar9 = (ulong)uVar8;
    }
    if ((uVar15 <= uVar9) ||
       ((pcVar16[uVar9] != 'F' &&
        ((((pcVar16[uVar9] != 'D' || (uVar15 <= (ulong)uVar8 + 1)) ||
          (0x29 < (byte)pcVar16[(ulong)uVar8 + 1] - 0x4f)) ||
         ((0x30100000001U >> ((ulong)((byte)pcVar16[(ulong)uVar8 + 1] - 0x4f) & 0x3f) & 1) == 0)))))
       ) goto switchD_1000043ba_caseD_55;
    goto switchD_1000043ba_caseD_46;
  case 'M':
    *(char **)this = pcVar16 + 1;
    local_40._0_8_ = parseType(this);
    if ((Node *)local_40._0_8_ != (Node *)0x0) {
      local_30 = (Node *)parseType(this);
      if (local_30 != (Node *)0x0) {
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::PointerToMemberType,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                            (this,(Node **)local_40,&local_30);
        goto LAB_100004ea5;
      }
    }
LAB_10000555b:
    pNVar11 = (Node *)0x0;
LAB_100004ea5:
    if (pNVar11 != (Node *)0x0) {
LAB_100004eae:
      plVar19 = *(long **)(this + 0x130);
      if (plVar19 == *(long **)(this + 0x138)) {
        pAVar3 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                   **)(this + 0x128);
        sVar18 = (long)plVar19 - (long)pAVar3;
        if (pAVar3 == this + 0x140) {
          pvVar12 = _malloc(sVar18 * 2);
          if (pvVar12 == (void *)0x0) goto LAB_100005b31;
          _memmove(pvVar12,pAVar3,sVar18);
          *(void **)(this + 0x128) = pvVar12;
        }
        else {
          pvVar12 = _realloc(pAVar3,sVar18 * 2);
          *(void **)(this + 0x128) = pvVar12;
          if (pvVar12 == (void *)0x0) {
LAB_100005b31:
                    /* WARNING: Subroutine does not return */
            _abort();
          }
        }
        plVar19 = (long *)((long)pvVar12 + sVar18);
        *(void **)(this + 0x138) = (void *)((long)pvVar12 + ((long)sVar18 >> 2) * 8);
      }
      *(long **)(this + 0x130) = plVar19 + 1;
      *plVar19 = (long)pNVar11;
      return pNVar11;
    }
    goto switchD_1000056fe_default;
  case 'O':
    *(char **)this = pcVar16 + 1;
    local_40._0_8_ = parseType(this);
    if ((Node *)local_40._0_8_ != (Node *)0x0) {
      local_30 = (Node *)CONCAT44(local_30._4_4_,1);
LAB_10000522f:
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::ReferenceType,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::ReferenceKind>
                          (this,(Node **)local_40,(ReferenceKind *)&local_30);
      goto LAB_100004eae;
    }
    goto switchD_1000056fe_default;
  case 'P':
    *(char **)this = pcVar16 + 1;
    local_40._0_8_ = parseType(this);
    if ((Node *)local_40._0_8_ != (Node *)0x0) {
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::PointerType,(anonymous_namespace)::itanium_demangle::Node*&>
                          (this,(Node **)local_40);
      goto LAB_100004eae;
    }
    goto switchD_1000056fe_default;
  case 'R':
    *(char **)this = pcVar16 + 1;
    local_40._0_8_ = parseType(this);
    if ((Node *)local_40._0_8_ != (Node *)0x0) {
      local_30 = (Node *)((ulong)local_30 & 0xffffffff00000000);
      goto LAB_10000522f;
    }
    goto switchD_1000056fe_default;
  case 'S':
    if ((1 < uVar15) && (pcVar16[1] == 't')) goto switchD_1000043ba_caseD_42;
    local_30 = (Node *)((ulong)local_30 & 0xffffffffffffff00);
    pNVar11 = (Node *)parseUnscopedName(this,(NameState *)0x0,(bool *)&local_30);
    if (pNVar11 != (Node *)0x0) {
      local_50 = pNVar11;
      if ((*(char **)(this + 8) == *(char **)this) || (**(char **)this != 'I')) {
        if (local_30._0_1_ != (ReferenceKind)0x0) {
          return pNVar11;
        }
      }
      else {
        if ((local_30._0_1_ != (ReferenceKind)0x0) &&
           (this[0x308] ==
            (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
             )0x0)) {
          return pNVar11;
        }
        if (local_30._0_1_ == (ReferenceKind)0x0) goto LAB_10000548f;
LAB_10000549f:
        local_40._0_8_ = parseTemplateArgs(this,false);
        if ((Node *)local_40._0_8_ == (Node *)0x0) goto switchD_1000056fe_default;
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameWithTemplateArgs,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                            (this,&local_50,(Node **)local_40);
      }
      goto LAB_100004eae;
    }
    goto switchD_1000056fe_default;
  case 'T':
    if (((1 < uVar15) && ((byte)pcVar16[1] - 0x65 < 0x11)) &&
       ((0x14001U >> ((byte)pcVar16[1] - 0x65 & 0x1f) & 1) != 0)) goto switchD_1000043ba_caseD_42;
    pNVar11 = (Node *)parseTemplateParam(this);
    auVar7._8_8_ = local_40._8_8_;
    auVar7._0_8_ = local_40._0_8_;
    auVar6._8_8_ = local_40._8_8_;
    auVar6._0_8_ = local_40._0_8_;
    if (pNVar11 != (Node *)0x0) {
      local_50 = pNVar11;
      if (((this[0x308] ==
            (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
             )0x1) && (local_40 = auVar6, *(char **)(this + 8) != *(char **)this)) &&
         (local_40 = auVar7, **(char **)this == 'I')) {
LAB_10000548f:
        PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul>::push_back
                  ((PODSmallVector<(anonymous_namespace)::itanium_demangle::Node*,32ul> *)
                   (this + 0x128),&local_50);
        goto LAB_10000549f;
      }
      goto LAB_100004eae;
    }
    goto switchD_1000056fe_default;
  case 'U':
switchD_1000043ba_caseD_55:
    pNVar11 = (Node *)parseQualifiedType(this);
    goto LAB_100004ea5;
  case 'a':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) {
LAB_100005b2c:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "signed char";
    goto LAB_100005393;
  case 'b':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "bool";
    goto LAB_10000542e;
  case 'c':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "char";
    goto LAB_10000542e;
  case 'd':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "double";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 6;
    break;
  case 'e':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "long double";
LAB_100005393:
    *(char **)((long)plVar10 + lVar13 + 0x20) = pcVar16;
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 0xb;
    break;
  case 'f':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "float";
    goto LAB_100004d9a;
  case 'g':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "__float128";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 10;
    break;
  case 'h':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "unsigned char";
    goto LAB_100005010;
  case 'i':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "int";
    goto LAB_100004c62;
  case 'j':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "unsigned int";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 0xc;
    break;
  case 'l':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "long";
    goto LAB_10000542e;
  case 'm':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "unsigned long";
LAB_100005010:
    *(char **)((long)plVar10 + lVar13 + 0x20) = pcVar16;
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 0xd;
    break;
  case 'n':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "__int128";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 8;
    break;
  case 'o':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "unsigned __int128";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 0x11;
    break;
  case 's':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "short";
LAB_100004d9a:
    *(char **)((long)plVar10 + lVar13 + 0x20) = pcVar16;
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 5;
    break;
  case 't':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "unsigned short";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 0xe;
    break;
  case 'u':
    pNVar14 = (Node *)(pcVar16 + 1);
    *(Node **)this = pNVar14;
    if ((pNVar11 != pNVar14) && (0xf5 < (byte)((char)*pNVar14 - 0x3aU))) {
      pNVar14 = (Node *)(pcVar16 + 2);
      uVar15 = uVar15 - 2;
      local_40._8_8_ = 0;
      do {
        uVar17 = local_40._8_8_;
        uVar9 = uVar15;
        local_40._0_8_ = pNVar14;
        *(undefined8 *)this = local_40._0_8_;
        local_40._8_8_ = (long)(char)*(Node *)(local_40._0_8_ + -1) + -0x30 + uVar17 * 10;
        if ((Node *)local_40._0_8_ == pNVar11) break;
        pNVar14 = (Node *)(local_40._0_8_ + 1);
        uVar15 = uVar9 - 1;
      } while ((byte)((char)*(Node *)local_40._0_8_ - 0x30U) < 10);
      if ((ulong)local_40._8_8_ <= uVar9) {
        lVar13 = (long)(char)*(Node *)(local_40._0_8_ + -1) + uVar17 * 10;
        pNVar14 = (Node *)(local_40._0_8_ + lVar13 + -0x30);
        *(Node **)this = pNVar14;
        if (local_40._8_8_ != 0) {
          if ((pNVar14 == pNVar11) || (*pNVar14 != (Node)0x49)) {
            pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,std::basic_string_view<char,std::char_traits<char>>&>
                                (this,(basic_string_view *)local_40);
          }
          else {
            *(Node **)this = (Node *)(local_40._0_8_ + lVar13 + -0x2f);
            local_30 = (Node *)parseType(this);
            if (((local_30 == (Node *)0x0) ||
                (pcVar16 = *(char **)this, pcVar16 == *(char **)(this + 8))) || (*pcVar16 != 'E'))
            goto switchD_1000056fe_default;
            *(char **)this = pcVar16 + 1;
            pNVar11 = make<(anonymous_namespace)::itanium_demangle::TransformedType,std::basic_string_view<char,std::char_traits<char>>&,(anonymous_namespace)::itanium_demangle::Node*&>
                                (this,(basic_string_view *)local_40,&local_30);
          }
          goto LAB_100004eae;
        }
      }
    }
switchD_1000056fe_default:
    pNVar14 = (Node *)0x0;
    break;
  case 'v':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "void";
LAB_10000542e:
    *(char **)((long)plVar10 + lVar13 + 0x20) = pcVar16;
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 4;
    break;
  case 'w':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "wchar_t";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 7;
    break;
  case 'x':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "long long";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 9;
    break;
  case 'y':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    *(char **)((long)plVar10 + lVar13 + 0x20) = "unsigned long long";
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 0x12;
    break;
  case 'z':
    *(char **)this = pcVar16 + 1;
    plVar19 = *(long **)(this + 0x1330);
    lVar13 = plVar19[1];
    plVar10 = plVar19;
    if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
      plVar10 = _malloc(0x1000);
      if (plVar10 == (long *)0x0) goto LAB_100005b2c;
      *plVar10 = (long)plVar19;
      plVar10[1] = 0;
      *(long **)(this + 0x1330) = plVar10;
      lVar13 = 0;
    }
    plVar10[1] = lVar13 + 0x20;
    pNVar14 = (Node *)((long)plVar10 + lVar13 + 0x10);
    *(undefined1 *)((long)plVar10 + lVar13 + 0x18) = 8;
    *(ushort *)((long)plVar10 + lVar13 + 0x19) =
         *(ushort *)((long)plVar10 + lVar13 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar10 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
    pcVar16 = "...";
LAB_100004c62:
    *(char **)((long)plVar10 + lVar13 + 0x20) = pcVar16;
    *(undefined8 *)((long)plVar10 + lVar13 + 0x28) = 3;
  }
switchD_100004f78_caseD_43:
  return pNVar14;
switchD_1000043ba_caseD_46:
  pNVar11 = (Node *)parseFunctionType(this);
  goto LAB_100004ea5;
}

