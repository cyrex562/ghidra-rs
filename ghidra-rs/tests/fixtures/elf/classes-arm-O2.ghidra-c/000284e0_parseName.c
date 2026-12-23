
/* WARNING: Type propagation algorithm not settling */
/* DWARF original prototype: Node *
   parseName(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, NameState * State) */

Node * __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseName(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *this,NameState *State)

{
  Kind KVar1;
  ushort uVar2;
  Node **ppNVar3;
  ModuleName *Scope;
  char *pcVar4;
  Node *pNVar5;
  BlockMeta *pBVar6;
  Node **ppNVar7;
  char *extraout_r1;
  char *last;
  undefined1 uVar8;
  Qualifiers QVar9;
  char *pcVar10;
  BlockMeta **ppBVar11;
  int iVar12;
  ModuleName *pMVar13;
  Node **ppNVar14;
  Node *unaff_r5;
  usize uVar15;
  BlockMeta *pBVar16;
  size_t sVar17;
  string_view local_7c;
  SaveTemplateParams local_74;
  Node *local_28;
  
                    /* Unresolved local var: bool IsSubst@[DW_OP_breg13(sp): +20]
                       Unresolved local var: Node * Result@[???] */
  ppNVar14 = (Node **)this->First;
  ppNVar7 = (Node **)this->Last;
  if (ppNVar7 == ppNVar14) {
LAB_00028554:
    pMVar13 = (ModuleName *)0x0;
    local_74.Parser =
         (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *)((uint)local_74.Parser & 0xffffff00);
    Scope = (ModuleName *)parseUnscopedName(this,State,(bool *)&local_74);
    if (Scope != (ModuleName *)0x0) {
      if ((this->Last == this->First) || (*this->First != 'I')) {
        if ((char)local_74.Parser != '\0') {
          Scope = (ModuleName *)0x0;
        }
LAB_000285e4:
        pMVar13 = Scope;
      }
      else {
                    /* Unresolved local var: Node * TA@[???] */
        if ((char)local_74.Parser == '\0') {
          ppNVar7 = (this->Subs).Last;
          if (ppNVar7 == (this->Subs).Cap) {
            ppNVar14 = (this->Subs).First;
            uVar15 = (int)ppNVar7 - (int)ppNVar14;
                    /* Unresolved local var: size_t S@[???] */
            if (ppNVar14 == (this->Subs).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
              ppNVar3 = malloc(uVar15 * 2);
              if (ppNVar3 == (Node **)0x0) goto LAB_00028c78;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg5(r5): 0; DW_OP_lit2; DW_OP_shra;
                       DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg5(r5): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
              memmoveFast((____u8)ppNVar3,(____u8)ppNVar14,uVar15);
              (this->Subs).First = ppNVar3;
            }
            else {
              ppNVar3 = realloc(ppNVar14,uVar15 * 2);
              (this->Subs).First = ppNVar3;
              if (ppNVar3 == (Node **)0x0) {
LAB_00028c78:
                    /* WARNING: Subroutine does not return */
                abort();
              }
            }
            ppNVar7 = (Node **)((int)ppNVar3 + uVar15);
            (this->Subs).Cap = ppNVar3 + ((int)uVar15 >> 1);
          }
          *ppNVar7 = (Node *)Scope;
          (this->Subs).Last = ppNVar7 + 1;
        }
        pNVar5 = parseTemplateArgs(this,State != (NameState *)0x0);
        if (pNVar5 != (Node *)0x0) {
          if (State != (NameState *)0x0) {
            State->EndsWithTemplateArgs = true;
          }
          ppBVar11 = &(this->ASTAllocator).Alloc.BlockList;
          pBVar16 = *ppBVar11;
          sVar17 = pBVar16->Current;
          if (sVar17 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
            pBVar6 = malloc(0x1000);
            if (pBVar6 == (BlockMeta *)0x0) {
LAB_00028c7c:
                    /* WARNING: Subroutine does not return */
              std::terminate();
            }
            sVar17 = 0;
            *ppBVar11 = pBVar6;
            pBVar6->Next = pBVar16;
            pBVar6->Current = 0;
            pBVar16 = pBVar6;
          }
          pBVar16->Current = sVar17 + 0x10;
          pMVar13 = (ModuleName *)((int)&pBVar16[1].Next + sVar17);
          (pMVar13->super_Node)._vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_00055474;
          *(undefined1 *)((int)&pBVar16[1].Current + sVar17) = 0x2d;
          uVar2 = *(ushort *)((int)&pBVar16[1].Current + sVar17 + 1);
          *(ModuleName **)((int)&pBVar16[2].Next + sVar17) = Scope;
          *(Node **)((int)&pBVar16[2].Current + sVar17) = pNVar5;
          *(ushort *)((int)&pBVar16[1].Current + sVar17 + 1) = uVar2 & 0xf000 | 0x540;
        }
      }
    }
    return &pMVar13->super_Node;
  }
  if (*(byte *)ppNVar14 == 0x5a) {
                    /* Unresolved local var: Node * Encoding@[???]
                       Unresolved local var: SaveTemplateParams
                       SaveTemplateParamsScope@[DW_OP_breg13(sp): +20]
                       Unresolved local var: Node * Entity@[???] */
    this->First = (char *)((int)ppNVar14 + 1);
    local_28 = parseEncoding(this,SUB41(ppNVar7,0));
    pcVar4 = (char *)0x0;
    last = extraout_r1;
    if (local_28 != (Node *)0x0) {
      pcVar4 = this->First;
      last = this->Last;
    }
    pNVar5 = (Node *)0x0;
    if (local_28 == (Node *)0x0 || pcVar4 == last) {
      return (Node *)0x0;
    }
    if (*pcVar4 != 'E') {
      return (Node *)0x0;
    }
    pcVar10 = pcVar4 + 1;
    this->First = pcVar10;
    if ((pcVar10 != last) && (*pcVar10 == 's')) {
      this->First = pcVar4 + 2;
                    /* Unresolved local var: Node * StringLitName@[DW_OP_breg13(sp): +20] */
      pcVar4 = parse_discriminator(pcVar4 + 2,last);
      this->First = pcVar4;
      local_74.Parser =
           (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                        (this,(char (*) [15])"string literal");
      pNVar5 = make<(anonymous_namespace)::itanium_demangle::LocalName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,&local_28,(Node **)&local_74);
      return pNVar5;
    }
    SaveTemplateParams::SaveTemplateParams(&local_74,this);
    pcVar4 = this->First;
    if ((pcVar4 == this->Last) || (*pcVar4 != 'd')) {
      local_7c.__data_ = (value_type *)parseName(this,State);
      if ((Node *)local_7c.__data_ == (Node *)0x0) goto LAB_00028b74;
      pcVar4 = parse_discriminator(this->First,this->Last);
      this->First = pcVar4;
    }
    else {
      this->First = pcVar4 + 1;
                    /* Unresolved local var: Node * N@[DW_OP_breg13(sp): +12] */
      parseNumber(&local_7c,this,true);
      pcVar4 = this->First;
      if ((pcVar4 == this->Last) || (*pcVar4 != '_')) goto LAB_00028b74;
      this->First = pcVar4 + 1;
      local_7c.__data_ = (value_type *)parseName(this,State);
      if ((Node *)local_7c.__data_ == (Node *)0x0) goto LAB_00028b74;
    }
    pNVar5 = make<(anonymous_namespace)::itanium_demangle::LocalName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                       (this,&local_28,(Node **)&local_7c);
LAB_00028b74:
    SaveTemplateParams::~SaveTemplateParams(&local_74);
    return pNVar5;
  }
  if (*(byte *)ppNVar14 != 0x4e) goto LAB_00028554;
                    /* Unresolved local var: Node * SoFar@[???] */
  ppNVar3 = (Node **)((int)ppNVar14 + 1);
  QVar9 = QualNone;
  this->First = (char *)ppNVar3;
  if (ppNVar3 == ppNVar7) {
LAB_0002868c:
    if ((ppNVar3 != ppNVar7) && (*(byte *)ppNVar3 == 0x56)) {
      ppNVar3 = (Node **)((int)ppNVar3 + 1);
      QVar9 = QVar9 | QualVolatile;
      this->First = (char *)ppNVar3;
    }
    if ((ppNVar3 != ppNVar7) && (*(byte *)ppNVar3 == 0x4b)) {
      ppNVar3 = (Node **)((int)ppNVar3 + 1);
      QVar9 = QVar9 | QualConst;
      this->First = (char *)ppNVar3;
    }
    if (State != (NameState *)0x0) {
      State->CVQualifiers = QVar9;
    }
    if (ppNVar3 == ppNVar7) {
LAB_0002871c:
      if (State == (NameState *)0x0) goto LAB_00028730;
      uVar8 = 0;
    }
    else if (*(byte *)ppNVar3 == 0x4f) {
      ppNVar3 = (Node **)((int)ppNVar3 + 1);
      this->First = (char *)ppNVar3;
      if (State == (NameState *)0x0) goto LAB_00028730;
      uVar8 = 2;
    }
    else {
      if (*(byte *)ppNVar3 != 0x52) goto LAB_0002871c;
      ppNVar3 = (Node **)((int)ppNVar3 + 1);
      this->First = (char *)ppNVar3;
      if (State == (NameState *)0x0) goto LAB_00028730;
      uVar8 = 1;
    }
    iVar12 = 8;
  }
  else {
    if (*(byte *)ppNVar3 != 0x48) {
                    /* Unresolved local var: Qualifiers CVTmp@[???]
                       Unresolved local var: Qualifiers CVR@[???] */
      if (*(byte *)ppNVar3 == 0x72) {
        ppNVar3 = (Node **)((int)ppNVar14 + 2);
        QVar9 = QualRestrict;
        this->First = (char *)ppNVar3;
      }
      goto LAB_0002868c;
    }
    ppNVar3 = (Node **)((int)ppNVar14 + 2);
    this->First = (char *)ppNVar3;
    if (State == (NameState *)0x0) goto LAB_00028730;
    uVar8 = true;
    iVar12 = 0x10;
  }
  (&State->CtorDtorConversion)[iVar12] = (bool)uVar8;
LAB_00028730:
  ppBVar11 = &(this->ASTAllocator).Alloc.BlockList;
  Scope = (ModuleName *)0x0;
LAB_00028764:
  if ((ppNVar3 != ppNVar7) && (*(byte *)ppNVar3 == 0x45)) {
    ppNVar3 = (Node **)((int)ppNVar3 + 1);
    this->First = (char *)ppNVar3;
    if (Scope != (ModuleName *)0x0) {
      ppNVar3 = (this->Subs).First;
      ppNVar7 = (this->Subs).Last;
    }
    if (Scope == (ModuleName *)0x0 || ppNVar3 == ppNVar7) {
      return (Node *)0x0;
    }
    (this->Subs).Last = ppNVar7 + -1;
    goto LAB_000285e4;
  }
  pMVar13 = (ModuleName *)0x0;
  if (State != (NameState *)0x0) {
    State->EndsWithTemplateArgs = false;
  }
  if ((ppNVar7 == ppNVar3) || (0x10 < *(byte *)ppNVar3 - 0x44)) {
switchD_000287a8_caseD_45:
    pMVar13 = (ModuleName *)parseUnqualifiedName(this,State,&Scope->super_Node,pMVar13);
    goto LAB_0002894c;
  }
  switch(*(byte *)ppNVar3) {
  case 0x44:
    if (((uint)((int)ppNVar7 - (int)ppNVar3) < 2) || ((*(byte *)((int)ppNVar3 + 1) | 0x20) != 0x74))
    goto switchD_000287a8_caseD_45;
    if (Scope != (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    pMVar13 = (ModuleName *)parseDecltype(this);
    break;
  default:
    goto switchD_000287a8_caseD_45;
  case 0x49:
                    /* Unresolved local var: Node * TA@[???] */
    if (Scope == (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    pNVar5 = parseTemplateArgs(this,State != (NameState *)0x0);
    KVar1 = KNodeArrayNode;
    if (pNVar5 != (Node *)0x0) {
      KVar1 = (Scope->super_Node).K;
      unaff_r5 = pNVar5;
    }
    if (pNVar5 == (Node *)0x0 || KVar1 == KNameWithTemplateArgs) {
      return (Node *)0x0;
    }
    if (State != (NameState *)0x0) {
      State->EndsWithTemplateArgs = true;
    }
    pBVar16 = *ppBVar11;
    sVar17 = pBVar16->Current;
    if (sVar17 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pBVar6 = malloc(0x1000);
      if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028c7c;
      sVar17 = 0;
      pBVar6->Next = pBVar16;
      pBVar6->Current = 0;
      *ppBVar11 = pBVar6;
      pBVar16 = pBVar6;
    }
    pBVar16->Current = sVar17 + 0x10;
    pMVar13 = (ModuleName *)((int)&pBVar16[1].Next + sVar17);
    (pMVar13->super_Node)._vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_00055474;
    *(undefined1 *)((int)&pBVar16[1].Current + sVar17) = 0x2d;
    uVar2 = *(ushort *)((int)&pBVar16[1].Current + sVar17 + 1);
    *(ModuleName **)((int)&pBVar16[2].Next + sVar17) = Scope;
    *(Node **)((int)&pBVar16[2].Current + sVar17) = unaff_r5;
    *(ushort *)((int)&pBVar16[1].Current + sVar17 + 1) = uVar2 & 0xf000 | 0x540;
    goto LAB_00028958;
  case 0x53:
                    /* Unresolved local var: ModuleName * Module@[???]
                       Unresolved local var: Node * S@[???] */
    if ((1 < (uint)((int)ppNVar7 - (int)ppNVar3)) && (*(byte *)((int)ppNVar3 + 1) == 0x74)) {
      pBVar16 = *ppBVar11;
      sVar17 = pBVar16->Current;
      this->First = (char *)((int)ppNVar3 + 2);
      if (sVar17 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pBVar6 = malloc(0x1000);
        if (pBVar6 == (BlockMeta *)0x0) goto LAB_00028c7c;
        sVar17 = 0;
        pBVar6->Next = pBVar16;
        pBVar6->Current = 0;
        *ppBVar11 = pBVar6;
        pBVar16 = pBVar6;
      }
      pBVar16->Current = sVar17 + 0x10;
      pMVar13 = (ModuleName *)((int)&pBVar16[1].Next + sVar17);
      (pMVar13->super_Node)._vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_000543f4;
      *(undefined1 *)((int)&pBVar16[1].Current + sVar17) = 8;
      uVar2 = *(ushort *)((int)&pBVar16[1].Current + sVar17 + 1);
      *(char **)((int)&pBVar16[2].Next + sVar17) = "std";
      *(undefined4 *)((int)&pBVar16[2].Current + sVar17) = 3;
      *(ushort *)((int)&pBVar16[1].Current + sVar17 + 1) = uVar2 & 0xf000 | 0x540;
      goto LAB_00028a80;
    }
    pMVar13 = (ModuleName *)parseSubstitution(this);
    if (pMVar13 == (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    if ((pMVar13->super_Node).K == KModuleName) goto switchD_000287a8_caseD_45;
LAB_00028a80:
    if (Scope != (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    ppNVar3 = (Node **)this->First;
    ppNVar7 = (Node **)this->Last;
    Scope = pMVar13;
    goto LAB_00028764;
  case 0x54:
    if (Scope != (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    pMVar13 = (ModuleName *)parseTemplateParam(this);
  }
LAB_0002894c:
  if (pMVar13 == (ModuleName *)0x0) {
    return (Node *)0x0;
  }
LAB_00028958:
  ppNVar7 = (this->Subs).Last;
  if (ppNVar7 == (this->Subs).Cap) {
    ppNVar14 = (this->Subs).First;
                    /* Unresolved local var: size_t S@[???] */
    uVar15 = (int)ppNVar7 - (int)ppNVar14;
    if (ppNVar14 == (this->Subs).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
      pNVar5 = malloc(uVar15 * 2);
      if (pNVar5 == (Node *)0x0) goto LAB_00028c78;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg6(r6): 0; DW_OP_lit2; DW_OP_shra;
                       DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg6(r6): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
      memmoveFast((____u8)pNVar5,(____u8)ppNVar14,uVar15);
      (this->Subs).First = (Node **)pNVar5;
      unaff_r5 = pNVar5;
    }
    else {
      pNVar5 = realloc(ppNVar14,uVar15 * 2);
      (this->Subs).First = (Node **)pNVar5;
      if (pNVar5 == (Node *)0x0) goto LAB_00028c78;
    }
    ppNVar7 = (Node **)((int)pNVar5 + uVar15);
    (this->Subs).Cap = (Node **)(&pNVar5->_vptr_Node + ((int)uVar15 >> 1));
  }
  ppNVar3 = (Node **)this->First;
  ppNVar14 = (Node **)this->Last;
  *ppNVar7 = &pMVar13->super_Node;
  (this->Subs).Last = ppNVar7 + 1;
  ppNVar7 = ppNVar3;
  Scope = pMVar13;
  if ((ppNVar3 != ppNVar14) && (ppNVar7 = ppNVar14, *(byte *)ppNVar3 == 0x4d)) {
    ppNVar3 = (Node **)((int)ppNVar3 + 1);
    this->First = (char *)ppNVar3;
  }
  goto LAB_00028764;
}

