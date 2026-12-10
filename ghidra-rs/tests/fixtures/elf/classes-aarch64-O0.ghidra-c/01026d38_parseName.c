
/* WARNING: Type propagation algorithm not settling */
/* DWARF original prototype: Node *
   parseName(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, NameState * State) */

Node * __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseName(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *this,NameState *State)

{
  char *pcVar1;
  byte *pbVar2;
  char *last;
  byte bVar3;
  ushort uVar4;
  char *pcVar5;
  Node *pNVar6;
  BlockMeta *pBVar7;
  Node **ppNVar8;
  Node *pNVar9;
  ModuleName *pMVar10;
  byte *pbVar11;
  size_t sVar12;
  Node **ppNVar13;
  byte *pbVar14;
  undefined1 uVar15;
  Qualifiers QVar16;
  long lVar17;
  ModuleName *Scope;
  Node *pNVar18;
  size_t sVar19;
  BlockMeta *pBVar20;
  Node **ppNVar21;
  Node *local_110;
  SaveTemplateParams local_108;
  Node *local_70 [2];
  
                    /* Unresolved local var: bool IsSubst@[DW_OP_breg31(sp): +8]
                       Unresolved local var: Node * Result@[???] */
  pbVar2 = (byte *)this->First;
  pbVar14 = (byte *)this->Last;
  if (pbVar14 == pbVar2) {
LAB_01026db4:
    local_108.Parser =
         (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *)((ulong)local_108.Parser & 0xffffffffffffff00);
    pNVar6 = parseUnscopedName(this,State,(bool *)&local_108);
    if (pNVar6 == (Node *)0x0) {
      return (Node *)0x0;
    }
    if ((this->Last == this->First) || (*this->First != 'I')) {
      pNVar9 = (Node *)0x0;
      if ((char)local_108.Parser == '\0') {
        pNVar9 = pNVar6;
      }
      return pNVar9;
    }
                    /* Unresolved local var: Node * TA@[???] */
    if (((ulong)local_108.Parser & 1) == 0) {
      ppNVar13 = (this->Subs).Last;
      if (ppNVar13 == (this->Subs).Cap) {
        ppNVar21 = (this->Subs).First;
        sVar19 = (long)ppNVar13 - (long)ppNVar21;
                    /* Unresolved local var: size_t S@[???] */
        if (ppNVar21 == (this->Subs).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
          ppNVar8 = malloc(sVar19 * 2);
          if (ppNVar8 == (Node **)0x0) goto LAB_01027410;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg21(x21): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg21(x21): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value] */
          memmove(ppNVar8,ppNVar21,sVar19);
          (this->Subs).First = ppNVar8;
        }
        else {
          ppNVar8 = realloc(ppNVar21,sVar19 * 2);
          (this->Subs).First = ppNVar8;
          if (ppNVar8 == (Node **)0x0) {
LAB_01027410:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        ppNVar13 = (Node **)((long)ppNVar8 + sVar19);
        (this->Subs).Cap = ppNVar8 + ((long)sVar19 >> 2);
      }
      *ppNVar13 = pNVar6;
      (this->Subs).Last = ppNVar13 + 1;
    }
    pNVar9 = parseTemplateArgs(this,State != (NameState *)0x0);
    if (pNVar9 == (Node *)0x0) {
      return (Node *)0x0;
    }
    if (State != (NameState *)0x0) {
      State->EndsWithTemplateArgs = true;
    }
    pBVar7 = (this->ASTAllocator).Alloc.BlockList;
    sVar12 = pBVar7->Current;
    if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar20 = malloc(0x1000);
      if (pBVar20 == (BlockMeta *)0x0) {
LAB_01027414:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      sVar12 = 0;
      pBVar20->Next = pBVar7;
      pBVar20->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar20;
      pBVar7 = pBVar20;
    }
    pBVar7->Current = sVar12 + 0x20;
    pNVar18 = (Node *)((long)&pBVar7[1].Next + sVar12);
    pNVar18->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_0105e2b8;
    uVar4 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
    *(Node **)((long)&pBVar7[2].Next + sVar12) = pNVar6;
    *(Node **)((long)&pBVar7[2].Current + sVar12) = pNVar9;
    *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 0x2d;
    *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar4 & 0xf000 | 0x540;
    return pNVar18;
  }
  if (*pbVar2 == 0x5a) {
                    /* Unresolved local var: Node * Encoding@[???]
                       Unresolved local var: SaveTemplateParams
                       SaveTemplateParamsScope@[DW_OP_breg31(sp): +8]
                       Unresolved local var: Node * Entity@[???] */
    this->First = (char *)(pbVar2 + 1);
    local_70[0] = parseEncoding(this,SUB81(State,0));
    if (local_70[0] == (Node *)0x0) {
      return (Node *)0x0;
    }
    pcVar5 = this->First;
    last = this->Last;
    if (pcVar5 == last) {
      return (Node *)0x0;
    }
    if (*pcVar5 != 'E') {
      return (Node *)0x0;
    }
    pcVar1 = pcVar5 + 1;
    this->First = pcVar1;
    if ((pcVar1 != last) && (*pcVar1 == 's')) {
      this->First = pcVar5 + 2;
                    /* Unresolved local var: Node * StringLitName@[DW_OP_breg31(sp): +8] */
      pcVar5 = parse_discriminator(pcVar5 + 2,last);
      this->First = pcVar5;
      local_108.Parser =
           (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                        (this,(char (*) [15])"string literal");
      pNVar6 = make<(anonymous_namespace)::itanium_demangle::LocalName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,local_70,(Node **)&local_108);
      return pNVar6;
    }
    SaveTemplateParams::SaveTemplateParams(&local_108,this);
    pcVar5 = this->First;
    if ((pcVar5 == this->Last) || (*pcVar5 != 'd')) {
                    /* try { // try from 010272bc to 010272c7 has its CatchHandler @ 0102741c */
      local_110 = parseName(this,State);
      if (local_110 != (Node *)0x0) {
        pcVar5 = parse_discriminator(this->First,this->Last);
        this->First = pcVar5;
LAB_010272dc:
        pNVar6 = make<(anonymous_namespace)::itanium_demangle::LocalName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (this,local_70,&local_110);
        goto LAB_010272f8;
      }
    }
    else {
                    /* Unresolved local var: Node * N@[DW_OP_breg31(sp): 0] */
      this->First = pcVar5 + 1;
      parseNumber(this,true);
      pcVar5 = this->First;
      if ((pcVar5 != this->Last) && (*pcVar5 == '_')) {
        this->First = pcVar5 + 1;
                    /* try { // try from 010272a4 to 010272af has its CatchHandler @ 01027418 */
        local_110 = parseName(this,State);
        if (local_110 != (Node *)0x0) goto LAB_010272dc;
      }
    }
    pNVar6 = (Node *)0x0;
LAB_010272f8:
    SaveTemplateParams::~SaveTemplateParams(&local_108);
    return pNVar6;
  }
  if (*pbVar2 != 0x4e) goto LAB_01026db4;
                    /* Unresolved local var: Node * SoFar@[???] */
  pbVar11 = pbVar2 + 1;
  this->First = (char *)pbVar11;
  if (pbVar11 == pbVar14) {
LAB_01026edc:
    QVar16 = QualNone;
LAB_01026ee0:
    if ((pbVar11 != pbVar14) && (*pbVar11 == 0x56)) {
      pbVar11 = pbVar11 + 1;
      QVar16 = QVar16 | QualVolatile;
      this->First = (char *)pbVar11;
    }
    if ((pbVar11 != pbVar14) && (*pbVar11 == 0x4b)) {
      pbVar11 = pbVar11 + 1;
      QVar16 = QVar16 | QualConst;
      this->First = (char *)pbVar11;
    }
    if (State != (NameState *)0x0) {
      State->CVQualifiers = QVar16;
    }
    if (pbVar11 == pbVar14) {
LAB_01026f70:
      if (State == (NameState *)0x0) goto LAB_01026f80;
      uVar15 = 0;
    }
    else if (*pbVar11 == 0x4f) {
      pbVar11 = pbVar11 + 1;
      this->First = (char *)pbVar11;
      if (State == (NameState *)0x0) goto LAB_01026f80;
      uVar15 = 2;
    }
    else {
      if (*pbVar11 != 0x52) goto LAB_01026f70;
      pbVar11 = pbVar11 + 1;
      this->First = (char *)pbVar11;
      if (State == (NameState *)0x0) goto LAB_01026f80;
      uVar15 = 1;
    }
    lVar17 = 8;
  }
  else {
    if (*pbVar11 != 0x48) {
                    /* Unresolved local var: Qualifiers CVTmp@[???]
                       Unresolved local var: Qualifiers CVR@[???] */
      if (*pbVar11 != 0x72) goto LAB_01026edc;
      pbVar11 = pbVar2 + 2;
      QVar16 = QualRestrict;
      this->First = (char *)pbVar11;
      goto LAB_01026ee0;
    }
    pbVar11 = pbVar2 + 2;
    this->First = (char *)pbVar11;
    if (State == (NameState *)0x0) goto LAB_01026f80;
    uVar15 = true;
    lVar17 = 0x18;
  }
  (&State->CtorDtorConversion)[lVar17] = (bool)uVar15;
LAB_01026f80:
  Scope = (ModuleName *)0x0;
  do {
    while( true ) {
      if ((pbVar11 != pbVar14) && (*pbVar11 == 0x45)) {
        this->First = (char *)(pbVar11 + 1);
        if (Scope == (ModuleName *)0x0) {
          return (Node *)0x0;
        }
        ppNVar13 = (this->Subs).Last;
        if ((this->Subs).First == ppNVar13) {
          return (Node *)0x0;
        }
        (this->Subs).Last = ppNVar13 + -1;
        return &Scope->super_Node;
      }
      if (State != (NameState *)0x0) {
        State->EndsWithTemplateArgs = false;
      }
      if (pbVar14 != pbVar11) break;
LAB_010270b8:
      pMVar10 = (ModuleName *)0x0;
LAB_010270bc:
                    /* Unresolved local var: ModuleName * Module@[???] */
      pMVar10 = (ModuleName *)parseUnqualifiedName(this,State,&Scope->super_Node,pMVar10);
LAB_010270cc:
      if (pMVar10 == (ModuleName *)0x0) {
        return (Node *)0x0;
      }
LAB_010270d4:
      ppNVar13 = (this->Subs).Last;
      if (ppNVar13 == (this->Subs).Cap) {
        ppNVar21 = (this->Subs).First;
        sVar19 = (long)ppNVar13 - (long)ppNVar21;
                    /* Unresolved local var: size_t S@[???] */
        if (ppNVar21 == (this->Subs).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
          ppNVar8 = malloc(sVar19 * 2);
          if (ppNVar8 == (Node **)0x0) goto LAB_01027410;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg22(x22): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg22(x22): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value] */
          memmove(ppNVar8,ppNVar21,sVar19);
          (this->Subs).First = ppNVar8;
        }
        else {
          ppNVar8 = realloc(ppNVar21,sVar19 * 2);
          (this->Subs).First = ppNVar8;
          if (ppNVar8 == (Node **)0x0) goto LAB_01027410;
        }
        ppNVar13 = (Node **)((long)ppNVar8 + sVar19);
        (this->Subs).Cap = ppNVar8 + ((long)sVar19 >> 2);
      }
      *ppNVar13 = &pMVar10->super_Node;
      pbVar11 = (byte *)this->First;
      pbVar2 = (byte *)this->Last;
      (this->Subs).Last = ppNVar13 + 1;
      pbVar14 = pbVar11;
      Scope = pMVar10;
      if ((pbVar11 != pbVar2) && (pbVar14 = pbVar2, *pbVar11 == 0x4d)) {
        pbVar11 = pbVar11 + 1;
        this->First = (char *)pbVar11;
      }
    }
    bVar3 = *pbVar11;
    pMVar10 = (ModuleName *)0x0;
    if (bVar3 < 0x53) {
      if (bVar3 == 0x44) {
        if (((ulong)((long)pbVar14 - (long)pbVar11) < 2) || ((pbVar11[1] | 0x20) != 0x74))
        goto LAB_010270b8;
        if (Scope != (ModuleName *)0x0) {
          return (Node *)0x0;
        }
        pMVar10 = (ModuleName *)parseDecltype(this);
        goto LAB_010270cc;
      }
      if (bVar3 != 0x49) goto LAB_010270bc;
      if (Scope == (ModuleName *)0x0) {
        return (Node *)0x0;
      }
                    /* Unresolved local var: Node * TA@[???] */
      pNVar6 = parseTemplateArgs(this,State != (NameState *)0x0);
      if (pNVar6 == (Node *)0x0) {
        return (Node *)0x0;
      }
      if ((Scope->super_Node).K == KNameWithTemplateArgs) {
        return (Node *)0x0;
      }
      if (State != (NameState *)0x0) {
        State->EndsWithTemplateArgs = true;
      }
      pBVar20 = (this->ASTAllocator).Alloc.BlockList;
      sVar12 = pBVar20->Current;
      pBVar7 = pBVar20;
      if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pBVar7 = malloc(0x1000);
        if (pBVar7 == (BlockMeta *)0x0) goto LAB_01027414;
        sVar12 = 0;
        pBVar7->Next = pBVar20;
        pBVar7->Current = 0;
        (this->ASTAllocator).Alloc.BlockList = pBVar7;
      }
      pBVar7->Current = sVar12 + 0x20;
      pMVar10 = (ModuleName *)((long)&pBVar7[1].Next + sVar12);
      (pMVar10->super_Node)._vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_0105e2b8;
      uVar4 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
      *(ModuleName **)((long)&pBVar7[2].Next + sVar12) = Scope;
      *(Node **)((long)&pBVar7[2].Current + sVar12) = pNVar6;
      *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 0x2d;
      *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar4 & 0xf000 | 0x540;
      goto LAB_010270d4;
    }
    if (bVar3 != 0x53) {
      if (bVar3 == 0x54) {
        if (Scope != (ModuleName *)0x0) {
          return (Node *)0x0;
        }
        pMVar10 = (ModuleName *)parseTemplateParam(this);
        goto LAB_010270cc;
      }
      goto LAB_010270bc;
    }
                    /* Unresolved local var: Node * S@[???] */
    if (((ulong)((long)pbVar14 - (long)pbVar11) < 2) || (pbVar11[1] != 0x74)) {
      pMVar10 = (ModuleName *)parseSubstitution(this);
      if (pMVar10 == (ModuleName *)0x0) {
        return (Node *)0x0;
      }
      if ((pMVar10->super_Node).K == KModuleName) goto LAB_010270bc;
    }
    else {
      pBVar20 = (this->ASTAllocator).Alloc.BlockList;
      this->First = (char *)(pbVar11 + 2);
      sVar12 = pBVar20->Current;
      pBVar7 = pBVar20;
      if (sVar12 - 0xfd0 < 0xfffffffffffff00f || sVar12 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pBVar7 = malloc(0x1000);
        if (pBVar7 == (BlockMeta *)0x0) goto LAB_01027414;
        sVar12 = 0;
        pBVar7->Next = pBVar20;
        pBVar7->Current = 0;
        (this->ASTAllocator).Alloc.BlockList = pBVar7;
      }
      pBVar7->Current = sVar12 + 0x20;
      pMVar10 = (ModuleName *)((long)&pBVar7[1].Next + sVar12);
      (pMVar10->super_Node)._vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_0105c1b8;
      uVar4 = *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1);
      *(undefined1 *)((long)&pBVar7[1].Current + sVar12) = 8;
      *(ushort *)((long)&pBVar7[1].Current + sVar12 + 1) = uVar4 & 0xf000 | 0x540;
      *(char **)((long)&pBVar7[2].Next + sVar12) = "std";
      *(undefined8 *)((long)&pBVar7[2].Current + sVar12) = 3;
    }
    if (Scope != (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    pbVar11 = (byte *)this->First;
    pbVar14 = (byte *)this->Last;
    Scope = pMVar10;
  } while( true );
}

