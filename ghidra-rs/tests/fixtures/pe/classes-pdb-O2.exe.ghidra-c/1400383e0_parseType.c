
Node * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::parseType(AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
            *this)

{
  longlong lVar1;
  char cVar2;
  BlockMeta *pBVar3;
  Node **_Memory;
  bool bVar4;
  uint uVar5;
  ulonglong uVar6;
  BlockMeta *pBVar7;
  Node *pNVar8;
  Node *pNVar9;
  Node **ppNVar10;
  ulonglong uVar11;
  undefined *puVar12;
  char *pcVar13;
  char *pcVar14;
  char (*pacVar15) [5];
  ulong64 uVar16;
  Node **ppNVar17;
  char *pcVar18;
  basic_string_view<char,std::__1::char_traits<char>_> local_60;
  Node *local_50;
  bool local_41;
  basic_string_view<char,std::__1::char_traits<char>_> local_40;
  Node *local_30;
  
  local_50 = (Node *)0x0;
  pcVar13 = this->First;
  pNVar9 = (Node *)this->Last;
  uVar11 = (longlong)pNVar9 - (longlong)pcVar13;
  if (uVar11 == 0) {
switchD_14003842c_caseD_42:
    pNVar9 = parseClassEnumType(this);
    goto LAB_140038f13;
  }
  cVar2 = *pcVar13;
  switch(cVar2) {
  case 'A':
    pNVar8 = (Node *)(pcVar13 + 1);
    this->First = (char *)pNVar8;
    local_30 = (Node *)0x0;
    if (pNVar9 == pNVar8) {
LAB_14003952f:
      pNVar9 = parseExpr(this);
      if (((pNVar9 == (Node *)0x0) || (pcVar13 = this->First, pcVar13 == this->Last)) ||
         (*pcVar13 != '_')) goto LAB_14003957b;
      this->First = pcVar13 + 1;
      local_30 = pNVar9;
    }
    else if ((int)(char)pNVar8->_padding_ - 0x30U < 10) {
      parseNumber((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                   *)&local_40,(basic_string_view<char,std::__1::char_traits<char>_> *)this,false);
      local_30 = make<_anonymous_namespace_::itanium_demangle::NameType,std::__1::basic_string_view<char,std::__1::char_traits<char>_>_>
                           (this,&local_40);
      pcVar13 = this->First;
      if ((pcVar13 == this->Last) || (*pcVar13 != '_')) goto LAB_14003957b;
      this->First = pcVar13 + 1;
    }
    else {
      if ((char)pNVar8->_padding_ != '_') goto LAB_14003952f;
      this->First = pcVar13 + 2;
    }
    local_40.__data_ = (char *)parseType(this);
    if ((Node *)local_40.__data_ != (Node *)0x0) {
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::ArrayType,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Node_*&>
                         (this,(Node **)&local_40,&local_30);
      goto LAB_140038f13;
    }
    goto LAB_14003957b;
  default:
    goto switchD_14003842c_caseD_42;
  case 'C':
    this->First = pcVar13 + 1;
    local_40.__data_ = (char *)parseType(this);
    if ((Node *)local_40.__data_ == (Node *)0x0) goto switchD_14003977e_default;
    pNVar9 = make<_anonymous_namespace_::itanium_demangle::PostfixQualifiedType,_anonymous_namespace_::itanium_demangle::Node_*&,const_char_(&)[9]>
                       (this,(Node **)&local_40,(char (*) [9])pNVar9);
    goto LAB_140038f1c;
  case 'D':
    if (uVar11 < 2) goto switchD_14003977e_default;
    cVar2 = pcVar13[1];
    pNVar8 = (Node *)0x0;
    switch(cVar2) {
    case 'A':
      if (uVar11 != 2) {
        cVar2 = pcVar13[2];
        this->First = pcVar13 + 3;
        switch(cVar2) {
        case 'i':
          pcVar13 = "_Accum";
LAB_14003997a:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[7]>
                             (this,(char (*) [7])pcVar13);
          return pNVar9;
        case 'j':
          pcVar13 = "unsigned _Accum";
          break;
        default:
          return (Node *)0x0;
        case 'l':
          pcVar13 = "long _Accum";
LAB_140039a04:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[12]>
                             (this,(char (*) [12])pcVar13);
          return pNVar9;
        case 'm':
          pcVar13 = "unsigned long _Accum";
LAB_140039a42:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[21]>
                             (this,(char (*) [21])pcVar13);
          return pNVar9;
        case 's':
          pcVar13 = "short _Accum";
LAB_140039a5b:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[13]>
                             (this,(char (*) [13])pcVar13);
          return pNVar9;
        case 't':
          pcVar13 = "unsigned short _Accum";
LAB_140039a1d:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[22]>
                             (this,(char (*) [22])pcVar13);
          return pNVar9;
        }
LAB_140039833:
        pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[16]>
                           (this,(char (*) [16])pcVar13);
        return pNVar9;
      }
      goto LAB_1400398af;
    case 'B':
    case 'U':
      local_41 = cVar2 == 'B';
      pNVar8 = (Node *)(pcVar13 + 2);
      this->First = (char *)pNVar8;
      if ((pNVar9 == pNVar8) || (9 < (int)(char)pNVar8->_padding_ - 0x30U)) {
        local_30 = parseExpr(this);
        if (local_30 == (Node *)0x0) break;
      }
      else {
        parseNumber((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                     *)&local_40,(basic_string_view<char,std::__1::char_traits<char>_> *)this,false)
        ;
        local_30 = make<_anonymous_namespace_::itanium_demangle::NameType,std::__1::basic_string_view<char,std::__1::char_traits<char>_>_>
                             (this,&local_40);
      }
      pcVar13 = this->First;
      if ((pcVar13 != this->Last) && (*pcVar13 == '_')) {
        this->First = pcVar13 + 1;
        pNVar9 = make<_anonymous_namespace_::itanium_demangle::BitIntType,_anonymous_namespace_::itanium_demangle::Node_*&,bool_&>
                           (this,&local_30,&local_41);
        goto LAB_140038f1c;
      }
      break;
    default:
      goto switchD_140038fe7_caseD_43;
    case 'F':
      this->First = pcVar13 + 2;
      local_60.__data_ = "16b";
      local_60.__size_ = 3;
      bVar4 = consumeIf(this,&local_60);
      if (bVar4) {
        pcVar13 = "std::bfloat16_t";
        goto LAB_140039833;
      }
      parseNumber((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                   *)&local_40,(basic_string_view<char,std::__1::char_traits<char>_> *)this,false);
      local_40.__data_ =
           (char *)make<_anonymous_namespace_::itanium_demangle::NameType,std::__1::basic_string_view<char,std::__1::char_traits<char>_>_>
                             (this,&local_40);
      pcVar13 = this->First;
      if ((pcVar13 != this->Last) && (*pcVar13 == '_')) {
        this->First = pcVar13 + 1;
        pNVar9 = make<_anonymous_namespace_::itanium_demangle::BinaryFPType,_anonymous_namespace_::itanium_demangle::Node_*&>
                           (this,(Node **)&local_40);
        return pNVar9;
      }
      break;
    case 'K':
    case 'k':
      local_40.__data_ = " decltype(auto)";
      if (cVar2 == 'k') {
        local_40.__data_ = " auto";
      }
      local_40.__size_ = 0xf;
      if (cVar2 == 'k') {
        local_40.__size_ = 5;
      }
      this->First = pcVar13 + 2;
      local_30 = parseName(this,(NameState *)0x0);
      if (local_30 == (Node *)0x0) {
        return (Node *)0x0;
      }
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::PostfixQualifiedType,_anonymous_namespace_::itanium_demangle::Node_*&,std::__1::basic_string_view<char,std::__1::char_traits<char>_>_&>
                         (this,&local_30,&local_40);
      return pNVar9;
    case 'O':
    case 'o':
    case 'w':
    case 'x':
      goto switchD_14003842c_caseD_46;
    case 'R':
      if (uVar11 != 2) {
        cVar2 = pcVar13[2];
        this->First = pcVar13 + 3;
        switch(cVar2) {
        case 'i':
          pcVar13 = "_Fract";
          goto LAB_14003997a;
        case 'j':
          pcVar13 = "unsigned _Fract";
          break;
        default:
          return (Node *)0x0;
        case 'l':
          pcVar13 = "long _Fract";
          goto LAB_140039a04;
        case 'm':
          pcVar13 = "unsigned long _Fract";
          goto LAB_140039a42;
        case 's':
          pcVar13 = "short _Fract";
          goto LAB_140039a5b;
        case 't':
          pcVar13 = "unsigned short _Fract";
          goto LAB_140039a1d;
        }
        goto LAB_140039833;
      }
LAB_1400398af:
      pcVar13 = pcVar13 + 3;
LAB_1400398b3:
      this->First = pcVar13;
      break;
    case 'S':
      pNVar8 = (Node *)(pcVar13 + 2);
      this->First = (char *)pNVar8;
      uVar11 = (longlong)pNVar9 - (longlong)pNVar8;
      if (pNVar9 == pNVar8) break;
      if (uVar11 < 2) {
        return (Node *)0x0;
      }
      if ((char)pNVar8->_padding_ != 'D') {
        return (Node *)0x0;
      }
      if (pcVar13[3] != 'R') {
        if (pcVar13[3] == 'A') {
          if (uVar11 < 3) goto LAB_1400399c4;
          cVar2 = pcVar13[4];
          this->First = pcVar13 + 5;
          pNVar8 = (Node *)0x0;
          switch(cVar2) {
          case 'i':
            pcVar13 = "_Sat _Accum";
            goto LAB_140039a04;
          case 'j':
            pcVar13 = "_Sat unsigned _Accum";
            goto LAB_140039a42;
          case 'k':
          case 'n':
          case 'o':
          case 'p':
          case 'q':
          case 'r':
            goto switchD_140038fe7_caseD_43;
          case 'l':
            pcVar13 = "_Sat long _Accum";
            goto LAB_140039a86;
          case 'm':
            pcVar13 = "_Sat unsigned long _Accum";
            goto LAB_140039adf;
          case 's':
            pcVar13 = "_Sat short _Accum";
            goto LAB_140039af8;
          case 't':
            pcVar13 = "_Sat unsigned short _Accum";
            goto LAB_140039a9f;
          }
        }
        break;
      }
      if (2 < uVar11) {
        cVar2 = pcVar13[4];
        this->First = pcVar13 + 5;
        pNVar8 = (Node *)0x0;
        switch(cVar2) {
        case 'i':
          pcVar13 = "_Sat _Fract";
          goto LAB_140039a04;
        case 'j':
          pcVar13 = "_Sat unsigned _Fract";
          goto LAB_140039a42;
        case 'k':
        case 'n':
        case 'o':
        case 'p':
        case 'q':
        case 'r':
          goto switchD_140038fe7_caseD_43;
        case 'l':
          pcVar13 = "_Sat long _Fract";
LAB_140039a86:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[17]>
                             (this,(char (*) [17])pcVar13);
          return pNVar9;
        case 'm':
          pcVar13 = "_Sat unsigned long _Fract";
LAB_140039adf:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[26]>
                             (this,(char (*) [26])pcVar13);
          return pNVar9;
        case 's':
          pcVar13 = "_Sat short _Fract";
LAB_140039af8:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[18]>
                             (this,(char (*) [18])pcVar13);
          return pNVar9;
        case 't':
          pcVar13 = "_Sat unsigned short _Fract";
LAB_140039a9f:
          pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[27]>
                             (this,(char (*) [27])pcVar13);
          return pNVar9;
        }
        break;
      }
LAB_1400399c4:
      pcVar13 = pcVar13 + 5;
      goto LAB_1400398b3;
    case 'T':
    case 't':
      pNVar9 = parseDecltype(this);
      goto LAB_140038f13;
    case 'a':
      this->First = pcVar13 + 2;
      pacVar15 = (char (*) [5])&DAT_140060f23;
      goto LAB_140039853;
    case 'c':
      this->First = pcVar13 + 2;
      pcVar13 = "decltype(auto)";
      goto LAB_140039873;
    case 'd':
      this->First = pcVar13 + 2;
      pcVar13 = "decimal64";
      goto LAB_1400398d1;
    case 'e':
      this->First = pcVar13 + 2;
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[11]>
                         (this,(char (*) [11])"decimal128");
      return pNVar9;
    case 'f':
      this->First = pcVar13 + 2;
      pcVar13 = "decimal32";
LAB_1400398d1:
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[10]>
                         (this,(char (*) [10])pcVar13);
      return pNVar9;
    case 'h':
      this->First = pcVar13 + 2;
      pacVar15 = (char (*) [5])&DAT_1400646cb;
LAB_140039853:
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[5]>
                         (this,pacVar15);
      return pNVar9;
    case 'i':
      this->First = pcVar13 + 2;
      pcVar13 = "char32_t";
      goto LAB_1400398f1;
    case 'n':
      this->First = pcVar13 + 2;
      pcVar13 = "std::nullptr_t";
LAB_140039873:
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[15]>
                         (this,(char (*) [15])pcVar13);
      return pNVar9;
    case 'p':
      this->First = pcVar13 + 2;
      local_40.__data_ = (char *)parseType(this);
      if ((Node *)local_40.__data_ != (Node *)0x0) {
        pNVar9 = make<_anonymous_namespace_::itanium_demangle::ParameterPackExpansion,_anonymous_namespace_::itanium_demangle::Node_*&>
                           (this,(Node **)&local_40);
        goto LAB_140038f1c;
      }
      break;
    case 's':
      this->First = pcVar13 + 2;
      pcVar13 = "char16_t";
LAB_1400398f1:
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[9]>
                         (this,(char (*) [9])pcVar13);
      return pNVar9;
    case 'u':
      this->First = pcVar13 + 2;
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[8]>
                         (this,(char (*) [8])"char8_t");
      return pNVar9;
    case 'v':
      pNVar9 = parseVectorType(this);
      goto LAB_140038f13;
    }
    goto switchD_14003977e_default;
  case 'F':
    goto switchD_14003842c_caseD_46;
  case 'G':
    this->First = pcVar13 + 1;
    local_40.__data_ = (char *)parseType(this);
    if ((Node *)local_40.__data_ != (Node *)0x0) {
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::PostfixQualifiedType,_anonymous_namespace_::itanium_demangle::Node_*&,const_char_(&)[11]>
                         (this,(Node **)&local_40,(char (*) [11])pNVar9);
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 'K':
  case 'V':
  case 'r':
    uVar6 = (ulonglong)(cVar2 == 'r');
    if ((uVar6 < uVar11) && (pcVar13[uVar6] == 'V')) {
      uVar6 = (ulonglong)((cVar2 == 'r') + 1);
    }
    uVar5 = (uint)uVar6;
    if (uVar6 < uVar11) {
      uVar5 = uVar5 + (pcVar13[uVar6] == 'K');
      uVar6 = (ulonglong)uVar5;
    }
    if ((uVar11 <= uVar6) ||
       ((pcVar13[uVar6] != 'F' &&
        ((((pcVar13[uVar6] != 'D' || (uVar11 <= (ulonglong)uVar5 + 1)) ||
          (0x29 < (byte)pcVar13[(ulonglong)uVar5 + 1] - 0x4f)) ||
         ((0x30100000001U >> ((ulonglong)((byte)pcVar13[(ulonglong)uVar5 + 1] - 0x4f) & 0x3f) & 1)
          == 0)))))) goto switchD_14003842c_caseD_55;
    goto switchD_14003842c_caseD_46;
  case 'M':
    this->First = pcVar13 + 1;
    local_40.__data_ = (char *)parseType(this);
    if (((Node *)local_40.__data_ != (Node *)0x0) &&
       (local_30 = parseType(this), local_30 != (Node *)0x0)) {
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::PointerToMemberType,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Node_*&>
                         (this,(Node **)&local_40,&local_30);
      goto LAB_140038f13;
    }
LAB_14003957b:
    pNVar9 = (Node *)0x0;
LAB_140038f13:
    if (pNVar9 != (Node *)0x0) {
LAB_140038f1c:
      ppNVar17 = (this->Subs).Last;
      if (ppNVar17 == (this->Subs).Cap) {
        _Memory = (this->Subs).First;
        uVar16 = (longlong)ppNVar17 - (longlong)_Memory;
        if (_Memory == (this->Subs).Inline) {
          ppNVar10 = malloc(uVar16 * 2);
          if (ppNVar10 == (Node **)0x0) goto LAB_140039b0f;
          memmoveFast((uchar *)ppNVar10,(uchar *)_Memory,uVar16);
          (this->Subs).First = ppNVar10;
        }
        else {
          ppNVar10 = realloc(_Memory,uVar16 * 2);
          (this->Subs).First = ppNVar10;
          if (ppNVar10 == (Node **)0x0) {
LAB_140039b0f:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        ppNVar17 = (Node **)((longlong)ppNVar10 + uVar16);
        (this->Subs).Cap = ppNVar10 + ((longlong)uVar16 >> 2);
      }
      (this->Subs).Last = ppNVar17 + 1;
      *ppNVar17 = pNVar9;
      return pNVar9;
    }
    goto switchD_14003977e_default;
  case 'O':
    this->First = pcVar13 + 1;
    local_40.__data_ = (char *)parseType(this);
    if ((Node *)local_40.__data_ != (Node *)0x0) {
      local_30 = (Node *)CONCAT44(local_30._4_4_,1);
LAB_140039290:
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::ReferenceType,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::ReferenceKind>
                         (this,(Node **)&local_40,(ReferenceKind *)&local_30);
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 'P':
    this->First = pcVar13 + 1;
    local_40.__data_ = (char *)parseType(this);
    if ((Node *)local_40.__data_ != (Node *)0x0) {
      pNVar9 = make<_anonymous_namespace_::itanium_demangle::PointerType,_anonymous_namespace_::itanium_demangle::Node_*&>
                         (this,(Node **)&local_40);
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 'R':
    this->First = pcVar13 + 1;
    local_40.__data_ = (char *)parseType(this);
    if ((Node *)local_40.__data_ != (Node *)0x0) {
      local_30 = (Node *)((ulonglong)local_30 & 0xffffffff00000000);
      goto LAB_140039290;
    }
    goto switchD_14003977e_default;
  case 'S':
    if ((1 < uVar11) && (pcVar13[1] == 't')) goto switchD_14003842c_caseD_42;
    local_30 = (Node *)((ulonglong)local_30 & 0xffffffffffffff00);
    pNVar9 = parseUnscopedName(this,(NameState *)0x0,(bool *)&local_30);
    if (pNVar9 != (Node *)0x0) {
      local_50 = pNVar9;
      if ((this->Last == this->First) || (*this->First != 'I')) {
        if ((char)local_30 != '\0') {
          return pNVar9;
        }
      }
      else {
        if (((char)local_30 != '\0') && (this->TryToParseTemplateArgs == false)) {
          return pNVar9;
        }
        if ((char)local_30 == '\0') goto LAB_1400394e5;
LAB_1400394f5:
        local_40.__data_ = (char *)parseTemplateArgs(this,false);
        if ((Node *)local_40.__data_ == (Node *)0x0) goto switchD_14003977e_default;
        pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameWithTemplateArgs,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Node_*&>
                           (this,&local_50,(Node **)&local_40);
      }
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 'T':
    if (((1 < uVar11) && ((byte)pcVar13[1] - 0x65 < 0x11)) &&
       ((0x14001U >> ((byte)pcVar13[1] - 0x65 & 0x1f) & 1) != 0)) goto switchD_14003842c_caseD_42;
    pNVar9 = parseTemplateParam(this);
    if (pNVar9 != (Node *)0x0) {
      local_50 = pNVar9;
      if (((this->TryToParseTemplateArgs == true) && (this->Last != this->First)) &&
         (*this->First == 'I')) {
LAB_1400394e5:
        PODSmallVector<`anonymous_namespace'::itanium_demangle::Node_*,32>::push_back
                  (&this->Subs,&local_50);
        goto LAB_1400394f5;
      }
      goto LAB_140038f1c;
    }
    goto switchD_14003977e_default;
  case 'U':
switchD_14003842c_caseD_55:
    pNVar9 = parseQualifiedType(this);
    goto LAB_140038f13;
  case 'a':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) {
LAB_140039b0a:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    lVar1 = (longlong)&pBVar7->Next + uVar16;
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    pcVar13 = "signed char";
    goto LAB_1400393ed;
  case 'b':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    puVar12 = &DAT_140064642;
    goto LAB_140039484;
  case 'c':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    puVar12 = &DAT_140061eb2;
    goto LAB_140039484;
  case 'd':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "double";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 6;
    break;
  case 'e':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    lVar1 = (longlong)&pBVar7->Next + uVar16;
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    pcVar13 = "long double";
LAB_1400393ed:
    pNVar8 = (Node *)(lVar1 + 0x10);
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = pcVar13;
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 0xb;
    break;
  case 'f':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    lVar1 = (longlong)&pBVar7->Next + uVar16;
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    pcVar13 = "float";
    goto LAB_140038e01;
  case 'g':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "__float128";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 10;
    break;
  case 'h':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    lVar1 = (longlong)&pBVar7->Next + uVar16;
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    pcVar13 = "unsigned char";
    goto LAB_14003907b;
  case 'i':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    lVar1 = (longlong)&pBVar7->Next + uVar16;
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    puVar12 = &DAT_140064647;
    goto LAB_140038cca;
  case 'j':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "unsigned int";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 0xc;
    break;
  case 'l':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    puVar12 = &DAT_140064658;
    goto LAB_140039484;
  case 'm':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    lVar1 = (longlong)&pBVar7->Next + uVar16;
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    pcVar13 = "unsigned long";
LAB_14003907b:
    pNVar8 = (Node *)(lVar1 + 0x10);
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = pcVar13;
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 0xd;
    break;
  case 'n':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "__int128";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 8;
    break;
  case 'o':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "unsigned __int128";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 0x11;
    break;
  case 's':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    lVar1 = (longlong)&pBVar7->Next + uVar16;
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    pcVar13 = "short";
LAB_140038e01:
    pNVar8 = (Node *)(lVar1 + 0x10);
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = pcVar13;
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 5;
    break;
  case 't':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "unsigned short";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 0xe;
    break;
  case 'u':
    pNVar8 = (Node *)(pcVar13 + 1);
    this->First = (char *)pNVar8;
    if ((pNVar9 != pNVar8) && (0xf5 < (byte)((char)pNVar8->_padding_ - 0x3aU))) {
      pNVar8 = (Node *)(pcVar13 + 2);
      pcVar13 = (char *)(uVar11 - 2);
      local_40.__size_ = (ulong64)(char *)0x0;
      do {
        pcVar18 = (char *)local_40.__size_;
        pcVar14 = pcVar13;
        local_40.__data_ = (char *)pNVar8;
        this->First = local_40.__data_;
        local_40.__size_ =
             ((longlong)(char)((Node *)((longlong)local_40.__data_ + -0x10))->field_0xf +
             (longlong)pcVar18 * 10) - 0x30;
        if ((Node *)local_40.__data_ == pNVar9) break;
        pNVar8 = (Node *)((longlong)&((Node *)local_40.__data_)->_padding_ + 1);
        pcVar13 = pcVar14 + -1;
      } while ((byte)((char)((Node *)local_40.__data_)->_padding_ - 0x30U) < 10);
      if (local_40.__size_ <= pcVar14) {
        lVar1 = (longlong)(char)((Node *)((longlong)local_40.__data_ + -0x10))->field_0xf +
                (longlong)pcVar18 * 10;
        pNVar8 = (Node *)((longlong)&((Node *)((longlong)local_40.__data_ + -0x30))->_padding_ +
                         lVar1);
        this->First = (char *)pNVar8;
        if ((char *)local_40.__size_ != (char *)0x0) {
          if ((pNVar8 == pNVar9) || ((char)pNVar8->_padding_ != 'I')) {
            pNVar9 = make<_anonymous_namespace_::itanium_demangle::NameType,std::__1::basic_string_view<char,std::__1::char_traits<char>_>_&>
                               (this,&local_40);
          }
          else {
            this->First = (char *)((longlong)local_40.__data_ + lVar1 + -0x2f);
            local_30 = parseType(this);
            if (((local_30 == (Node *)0x0) || (pcVar13 = this->First, pcVar13 == this->Last)) ||
               (*pcVar13 != 'E')) goto switchD_14003977e_default;
            this->First = pcVar13 + 1;
            pNVar9 = make<_anonymous_namespace_::itanium_demangle::TransformedType,std::__1::basic_string_view<char,std::__1::char_traits<char>_>_&,_anonymous_namespace_::itanium_demangle::Node_*&>
                               (this,&local_40,&local_30);
          }
          goto LAB_140038f1c;
        }
      }
    }
switchD_14003977e_default:
    pNVar8 = (Node *)0x0;
    break;
  case 'v':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    puVar12 = &DAT_14006463d;
LAB_140039484:
    *(undefined **)((longlong)&pBVar7[2].Next + uVar16) = puVar12;
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 4;
    break;
  case 'w':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "wchar_t";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 7;
    break;
  case 'x':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "long long";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 9;
    break;
  case 'y':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    pNVar8 = (Node *)((longlong)&pBVar7[1].Next + uVar16);
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    *(char **)((longlong)&pBVar7[2].Next + uVar16) = "unsigned long long";
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 0x12;
    break;
  case 'z':
    this->First = pcVar13 + 1;
    pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar3->Current;
    pBVar7 = pBVar3;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar7 = malloc(0x1000);
      if (pBVar7 == (BlockMeta *)0x0) goto LAB_140039b0a;
      pBVar7->Next = pBVar3;
      pBVar7->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar7;
      uVar16 = 0;
    }
    pBVar7->Current = uVar16 + 0x20;
    lVar1 = (longlong)&pBVar7->Next + uVar16;
    *(undefined2 *)((longlong)&pBVar7[1].Current + uVar16) = 0x4008;
    *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar7[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar7[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
    puVar12 = &DAT_1400628ba;
LAB_140038cca:
    pNVar8 = (Node *)(lVar1 + 0x10);
    *(undefined **)((longlong)&pBVar7[2].Next + uVar16) = puVar12;
    *(undefined8 *)((longlong)&pBVar7[2].Current + uVar16) = 3;
  }
switchD_140038fe7_caseD_43:
  return pNVar8;
switchD_14003842c_caseD_46:
  pNVar9 = parseFunctionType(this);
  goto LAB_140038f13;
}

