
Node * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::parseName(AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
            *this,NameState *param_1)

{
  Node **ppNVar1;
  Node *pNVar2;
  char *pcVar3;
  char *pcVar4;
  ModuleName *pMVar5;
  Node **ppNVar6;
  ModuleName *pMVar7;
  Node *pNVar8;
  BlockMeta *pBVar9;
  char *pcVar10;
  undefined1 uVar11;
  Qualifiers QVar12;
  Node **ppNVar13;
  BlockMeta *pBVar14;
  longlong lVar15;
  ulong64 uVar16;
  SaveTemplateParams local_f0;
  Node *local_58 [2];
  Node *local_48;
  
  pcVar3 = this->First;
  pcVar4 = this->Last;
  if (pcVar4 == pcVar3) {
LAB_140039d87:
    local_f0.Parser =
         (AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
          *)((ulonglong)local_f0.Parser & 0xffffffffffffff00);
    pNVar2 = parseUnscopedName(this,param_1,(bool *)&local_f0);
    if (pNVar2 != (Node *)0x0) {
      if ((this->Last == this->First) || (*this->First != 'I')) {
        if ((char)local_f0.Parser != '\0') {
          pNVar2 = (Node *)0x0;
        }
        return pNVar2;
      }
      if ((char)local_f0.Parser == '\0') {
        ppNVar13 = (this->Subs).Last;
        if (ppNVar13 == (this->Subs).Cap) {
          ppNVar1 = (this->Subs).First;
          uVar16 = (longlong)ppNVar13 - (longlong)ppNVar1;
          if (ppNVar1 == (this->Subs).Inline) {
            ppNVar6 = malloc(uVar16 * 2);
            if (ppNVar6 == (Node **)0x0) goto LAB_14003a43e;
            memmoveFast((uchar *)ppNVar6,(uchar *)ppNVar1,uVar16);
            (this->Subs).First = ppNVar6;
          }
          else {
            ppNVar6 = realloc(ppNVar1,uVar16 * 2);
            (this->Subs).First = ppNVar6;
            if (ppNVar6 == (Node **)0x0) {
LAB_14003a43e:
                    /* WARNING: Subroutine does not return */
              abort();
            }
          }
          ppNVar13 = (Node **)((longlong)ppNVar6 + uVar16);
          (this->Subs).Cap = ppNVar6 + ((longlong)uVar16 >> 2);
        }
        (this->Subs).Last = ppNVar13 + 1;
        *ppNVar13 = pNVar2;
      }
      pNVar8 = parseTemplateArgs(this,param_1 != (NameState *)0x0);
      if (pNVar8 != (Node *)0x0) {
        if (param_1 != (NameState *)0x0) {
          param_1->EndsWithTemplateArgs = true;
        }
        pBVar14 = (this->ASTAllocator).Alloc.BlockList;
        uVar16 = pBVar14->Current;
        if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
          pBVar9 = malloc(0x1000);
          if (pBVar9 == (BlockMeta *)0x0) {
LAB_14003a443:
                    /* WARNING: Subroutine does not return */
            std::terminate();
          }
          pBVar9->Next = pBVar14;
          pBVar9->Current = 0;
          (this->ASTAllocator).Alloc.BlockList = pBVar9;
          uVar16 = 0;
          pBVar14 = pBVar9;
        }
        pBVar14->Current = uVar16 + 0x20;
        *(undefined2 *)((longlong)&pBVar14[1].Current + uVar16) = 0x402d;
        *(byte *)((longlong)&pBVar14[1].Current + uVar16 + 2) =
             *(byte *)((longlong)&pBVar14[1].Current + uVar16 + 2) & 0xf0 | 5;
        *(undefined ***)((longlong)&pBVar14[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140064138;
        *(Node **)((longlong)&pBVar14[2].Next + uVar16) = pNVar2;
        *(Node **)((longlong)&pBVar14[2].Current + uVar16) = pNVar8;
        return (Node *)((longlong)&pBVar14[1].Next + uVar16);
      }
    }
    return (Node *)0x0;
  }
  if (*pcVar3 == 'Z') {
    this->First = pcVar3 + 1;
    local_48 = parseEncoding(this,true);
    if (local_48 == (Node *)0x0) {
      return (Node *)0x0;
    }
    pcVar3 = this->First;
    pcVar4 = this->Last;
    if (pcVar3 == pcVar4) {
      return (Node *)0x0;
    }
    if (*pcVar3 != 'E') {
      return (Node *)0x0;
    }
    pcVar10 = pcVar3 + 1;
    this->First = pcVar10;
    if ((pcVar10 != pcVar4) && (*pcVar10 == 's')) {
      this->First = pcVar3 + 2;
      pcVar3 = parse_discriminator(pcVar3 + 2,pcVar4);
      this->First = pcVar3;
      local_f0.Parser =
           (AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
            *)make<_anonymous_namespace_::itanium_demangle::NameType,const_char_(&)[15]>
                        (this,(char (*) [15])"string literal");
      pNVar2 = make<_anonymous_namespace_::itanium_demangle::LocalName,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Node_*&>
                         (this,&local_48,(Node **)&local_f0);
      return pNVar2;
    }
    SaveTemplateParams::SaveTemplateParams(&local_f0,this);
    pcVar3 = this->First;
    if ((pcVar3 == this->Last) || (*pcVar3 != 'd')) {
      local_58[0] = parseName(this,param_1);
      if (local_58[0] != (Node *)0x0) {
        pcVar3 = parse_discriminator(this->First,this->Last);
        this->First = pcVar3;
LAB_14003a2f9:
        pNVar2 = make<_anonymous_namespace_::itanium_demangle::LocalName,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Node_*&>
                           (this,&local_48,local_58);
        goto LAB_14003a310;
      }
    }
    else {
      this->First = pcVar3 + 1;
      parseNumber((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                   *)local_58,(basic_string_view<char,std::__1::char_traits<char>_> *)this,true);
      pcVar3 = this->First;
      if ((pcVar3 != this->Last) && (*pcVar3 == '_')) {
        this->First = pcVar3 + 1;
        local_58[0] = parseName(this,param_1);
        if (local_58[0] != (Node *)0x0) goto LAB_14003a2f9;
      }
    }
    pNVar2 = (Node *)0x0;
LAB_14003a310:
    SaveTemplateParams::~SaveTemplateParams(&local_f0);
    return pNVar2;
  }
  if (*pcVar3 != 'N') goto LAB_140039d87;
  pcVar10 = pcVar3 + 1;
  this->First = pcVar10;
  QVar12 = QualNone;
  if (pcVar10 == pcVar4) {
LAB_140039eb9:
    if ((pcVar10 != pcVar4) && (*pcVar10 == 'V')) {
      pcVar10 = pcVar10 + 1;
      this->First = pcVar10;
      QVar12 = QVar12 | QualVolatile;
    }
    if ((pcVar10 != pcVar4) && (*pcVar10 == 'K')) {
      pcVar10 = pcVar10 + 1;
      this->First = pcVar10;
      QVar12 = QVar12 | QualConst;
    }
    if (param_1 != (NameState *)0x0) {
      param_1->CVQualifiers = QVar12;
    }
    if (pcVar10 == pcVar4) {
LAB_140039f29:
      if (param_1 == (NameState *)0x0) goto LAB_140039f3a;
      lVar15 = 8;
      uVar11 = false;
    }
    else if (*pcVar10 == 'O') {
      pcVar10 = pcVar10 + 1;
      this->First = pcVar10;
      if (param_1 == (NameState *)0x0) goto LAB_140039f3a;
      uVar11 = 2;
      lVar15 = 8;
    }
    else {
      if (*pcVar10 != 'R') goto LAB_140039f29;
      pcVar10 = pcVar10 + 1;
      this->First = pcVar10;
      if (param_1 == (NameState *)0x0) goto LAB_140039f3a;
      uVar11 = true;
      lVar15 = 8;
    }
  }
  else {
    if (*pcVar10 != 'H') {
      if (*pcVar10 == 'r') {
        pcVar10 = pcVar3 + 2;
        this->First = pcVar10;
        QVar12 = QualRestrict;
      }
      goto LAB_140039eb9;
    }
    pcVar10 = pcVar3 + 2;
    this->First = pcVar10;
    if (param_1 == (NameState *)0x0) goto LAB_140039f3a;
    uVar11 = true;
    lVar15 = 0x18;
  }
  (&param_1->CtorDtorConversion)[lVar15] = (bool)uVar11;
LAB_140039f3a:
  pMVar5 = (ModuleName *)0x0;
LAB_140039f50:
  if ((pcVar10 != pcVar4) && (*pcVar10 == 'E')) {
    this->First = pcVar10 + 1;
    if (pMVar5 == (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    ppNVar13 = (this->Subs).Last;
    if ((this->Subs).First == ppNVar13) {
      return (Node *)0x0;
    }
    (this->Subs).Last = ppNVar13 + -1;
    return (Node *)pMVar5;
  }
  if (param_1 != (NameState *)0x0) {
    param_1->EndsWithTemplateArgs = false;
  }
  if (pcVar4 == pcVar10) {
LAB_140039fb0:
    pMVar7 = (ModuleName *)0x0;
switchD_140039f82_caseD_45:
    pMVar5 = (ModuleName *)parseUnqualifiedName(this,param_1,(Node *)pMVar5,pMVar7);
    goto LAB_140039fc1;
  }
  pMVar7 = (ModuleName *)0x0;
  switch(*pcVar10) {
  case 'D':
    if (((ulonglong)((longlong)pcVar4 - (longlong)pcVar10) < 2) ||
       ((byte)(pcVar10[1] | 0x20U) != 0x74)) goto LAB_140039fb0;
    if (pMVar5 != (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    pMVar5 = (ModuleName *)parseDecltype(this);
    break;
  default:
    goto switchD_140039f82_caseD_45;
  case 'I':
    if (pMVar5 == (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    pNVar2 = parseTemplateArgs(this,param_1 != (NameState *)0x0);
    if (pNVar2 == (Node *)0x0) {
      return (Node *)0x0;
    }
    if (*(Kind *)&pMVar5->_padding_ == KNameWithTemplateArgs) {
      return (Node *)0x0;
    }
    if (param_1 != (NameState *)0x0) {
      param_1->EndsWithTemplateArgs = true;
    }
    pBVar14 = (this->ASTAllocator).Alloc.BlockList;
    uVar16 = pBVar14->Current;
    pBVar9 = pBVar14;
    if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
      pBVar9 = malloc(0x1000);
      if (pBVar9 == (BlockMeta *)0x0) goto LAB_14003a443;
      pBVar9->Next = pBVar14;
      pBVar9->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar9;
      uVar16 = 0;
    }
    pBVar9->Current = uVar16 + 0x20;
    *(undefined2 *)((longlong)&pBVar9[1].Current + uVar16) = 0x402d;
    *(byte *)((longlong)&pBVar9[1].Current + uVar16 + 2) =
         *(byte *)((longlong)&pBVar9[1].Current + uVar16 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar9[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140064138;
    *(ModuleName **)((longlong)&pBVar9[2].Next + uVar16) = pMVar5;
    pMVar5 = (ModuleName *)((longlong)&pBVar9[1].Next + uVar16);
    *(Node **)((longlong)&pBVar9[2].Current + uVar16) = pNVar2;
    goto LAB_140039fcd;
  case 'S':
    if ((1 < (ulonglong)((longlong)pcVar4 - (longlong)pcVar10)) && (pcVar10[1] == 't')) {
      this->First = pcVar10 + 2;
      pBVar14 = (this->ASTAllocator).Alloc.BlockList;
      uVar16 = pBVar14->Current;
      pBVar9 = pBVar14;
      if (uVar16 - 0xfd0 < 0xfffffffffffff010) {
        pBVar9 = malloc(0x1000);
        if (pBVar9 == (BlockMeta *)0x0) goto LAB_14003a443;
        pBVar9->Next = pBVar14;
        pBVar9->Current = 0;
        (this->ASTAllocator).Alloc.BlockList = pBVar9;
        uVar16 = 0;
      }
      pBVar9->Current = uVar16 + 0x20;
      pMVar7 = (ModuleName *)((longlong)&pBVar9[1].Next + uVar16);
      *(undefined2 *)((longlong)&pBVar9[1].Current + uVar16) = 0x4008;
      *(byte *)((longlong)&pBVar9[1].Current + uVar16 + 2) =
           *(byte *)((longlong)&pBVar9[1].Current + uVar16 + 2) & 0xf0 | 5;
      *(undefined ***)((longlong)&pBVar9[1].Next + uVar16) = &PTR_hasRHSComponentSlow_140060de0;
      *(undefined **)((longlong)&pBVar9[2].Next + uVar16) = &DAT_140060f1f;
      *(undefined8 *)((longlong)&pBVar9[2].Current + uVar16) = 3;
      goto LAB_14003a22f;
    }
    pMVar7 = (ModuleName *)parseSubstitution(this);
    if (pMVar7 == (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    if (*(Kind *)&pMVar7->_padding_ == KModuleName) goto switchD_140039f82_caseD_45;
LAB_14003a22f:
    if (pMVar5 != (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    pcVar10 = this->First;
    pcVar4 = this->Last;
    pMVar5 = pMVar7;
    goto LAB_140039f50;
  case 'T':
    if (pMVar5 != (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    pMVar5 = (ModuleName *)parseTemplateParam(this);
  }
LAB_140039fc1:
  if (pMVar5 == (ModuleName *)0x0) {
    return (Node *)0x0;
  }
LAB_140039fcd:
  ppNVar13 = (this->Subs).Last;
  if (ppNVar13 == (this->Subs).Cap) {
    ppNVar1 = (this->Subs).First;
    uVar16 = (longlong)ppNVar13 - (longlong)ppNVar1;
    if (ppNVar1 == (this->Subs).Inline) {
      ppNVar6 = malloc(uVar16 * 2);
      if (ppNVar6 == (Node **)0x0) goto LAB_14003a43e;
      memmoveFast((uchar *)ppNVar6,(uchar *)ppNVar1,uVar16);
      (this->Subs).First = ppNVar6;
    }
    else {
      ppNVar6 = realloc(ppNVar1,uVar16 * 2);
      (this->Subs).First = ppNVar6;
      if (ppNVar6 == (Node **)0x0) goto LAB_14003a43e;
    }
    ppNVar13 = (Node **)((longlong)ppNVar6 + uVar16);
    (this->Subs).Cap = ppNVar6 + ((longlong)uVar16 >> 2);
  }
  (this->Subs).Last = ppNVar13 + 1;
  *ppNVar13 = (Node *)pMVar5;
  pcVar10 = this->First;
  pcVar3 = this->Last;
  pcVar4 = pcVar10;
  if (pcVar10 != pcVar3) {
    pcVar4 = pcVar3;
    if (*pcVar10 == 'M') {
      pcVar10 = pcVar10 + 1;
      this->First = pcVar10;
    }
  }
  goto LAB_140039f50;
}

