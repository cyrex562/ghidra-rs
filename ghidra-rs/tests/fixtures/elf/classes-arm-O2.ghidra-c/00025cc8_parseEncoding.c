
/* WARNING: Type propagation algorithm not settling */
/* DWARF original prototype: Node *
   parseEncoding(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, bool ParseParams) */

Node * __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseEncoding(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *this,bool ParseParams)

{
  byte bVar1;
  ushort uVar2;
  undefined4 uVar3;
  bool bVar4;
  byte *pbVar5;
  ForwardTemplateReference **ppFVar6;
  c_int cVar7;
  char *pcVar8;
  Node *pNVar9;
  BlockMeta *pBVar10;
  Node **dest;
  bool ParseParams_00;
  bool ParseParams_01;
  byte *pbVar11;
  char *pcVar12;
  char *extraout_r1;
  uint uVar13;
  Node **args_1;
  Node **ppNVar14;
  Node **args_1_00;
  Node **extraout_r2;
  Node **args_1_01;
  Node **args_1_02;
  Node **args_1_03;
  Node **args_1_04;
  Node **args_1_05;
  Node **args_1_06;
  Node **ppNVar15;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **ppPVar16;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *pPVar17;
  ForwardTemplateReference **ppFVar18;
  uint uVar19;
  Node **ppNVar20;
  Node **src;
  u8 *puVar21;
  BlockMeta *pBVar22;
  int iVar23;
  u8 *puVar24;
  size_t sVar25;
  usize uVar26;
  Node *pNVar27;
  BlockMeta **ppBVar28;
  bool bVar29;
  bool bVar30;
  Node *local_9c;
  Node *local_98;
  NodeArray local_94;
  Node *local_8c;
  Node *local_88;
  NameState local_84;
  SaveTemplateParams SStack_70;
  
                    /* Unresolved local var: SaveTemplateParams
                       SaveTemplateParamsScope@[DW_OP_breg13(sp): +80]
                       Unresolved local var: NameState NameInfo@[DW_OP_breg13(sp): +60]
                       Unresolved local var: Node * Name@[DW_OP_breg13(sp): +56]
                       Unresolved local var: Node * Attrs@[DW_OP_breg13(sp): +52]
                       Unresolved local var: Node * ReturnType@[DW_OP_breg13(sp): +40]
                       Unresolved local var: Node * Requires@[DW_OP_breg13(sp): +36]
                       Unresolved local var: NodeArray Params@[???]
                       Unresolved local var: anon_class_4_1_8991fb9c IsEndOfEncoding@[???] */
  SaveTemplateParams::SaveTemplateParams(&SStack_70,this);
  pbVar5 = (byte *)this->First;
  pbVar11 = (byte *)this->Last;
  if (pbVar11 == pbVar5) {
LAB_00025de0:
    local_84.ReferenceQualifier = FrefQualNone;
    local_84.CVQualifiers = QualNone;
    local_84._0_4_ = local_84._0_4_ & 0xffff0000;
    local_84.ForwardTemplateRefsBegin =
         (int)(this->ForwardTemplateRefs).Last - (int)(this->ForwardTemplateRefs).First >> 2;
    local_84.HasExplicitObjectParameter = false;
    pNVar27 = parseName(this,&local_84);
    local_88 = pNVar27;
    if (pNVar27 != (Node *)0x0) {
                    /* Unresolved local var: size_t I@[???]
                       Unresolved local var: size_t E@[???] */
      ppFVar6 = (this->ForwardTemplateRefs).First;
      uVar19 = (int)(this->ForwardTemplateRefs).Last - (int)ppFVar6 >> 2;
      if (local_84.ForwardTemplateRefsBegin < uVar19) {
        ppPVar16 = (this->TemplateParams).First;
                    /* Unresolved local var: size_t Idx@[???] */
        if ((ppPVar16 == (this->TemplateParams).Last) ||
           (pPVar17 = *ppPVar16,
           pPVar17 == (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)0x0))
        goto LAB_0002670c;
        ppNVar14 = pPVar17->First;
        ppNVar20 = pPVar17->Last;
        iVar23 = uVar19 - local_84.ForwardTemplateRefsBegin;
        ppFVar18 = ppFVar6 + local_84.ForwardTemplateRefsBegin;
        do {
          uVar19 = (*ppFVar18)->Index;
          if ((uint)((int)ppNVar20 - (int)ppNVar14 >> 2) <= uVar19) goto LAB_0002670c;
          iVar23 = iVar23 + -1;
          (*ppFVar18)->Ref = ppNVar14[uVar19];
          ppFVar18 = ppFVar18 + 1;
        } while (iVar23 != 0);
      }
      puVar21 = (u8 *)this->First;
      puVar24 = (u8 *)this->Last;
      ppFVar6 = ppFVar6 + local_84.ForwardTemplateRefsBegin;
      (this->ForwardTemplateRefs).Last = ppFVar6;
      if (puVar24 != puVar21) {
        ppFVar6 = (ForwardTemplateReference **)(uint)*puVar21;
      }
      if ((puVar24 == puVar21 || ppFVar6 == (ForwardTemplateReference **)0x2e) ||
         (ppFVar6 == (ForwardTemplateReference **)0x45 ||
          ppFVar6 == (ForwardTemplateReference **)0x5f)) goto LAB_00026710;
      local_8c = (Node *)0x0;
                    /* Unresolved local var: size_type __rlen@[???] */
      if (((uint)((int)puVar24 - (int)puVar21) < 0xd) ||
         (cVar7 = bcmp(puVar21,(u8 *)"Ua9enable_ifI",0xd), cVar7 != 0)) {
LAB_00025eec:
        local_98 = (Node *)0x0;
        if (((local_84.CtorDtorConversion != false) || ((local_84._0_4_ & 0x100) == 0)) ||
           (local_98 = parseType(this), local_98 != (Node *)0x0)) {
          bVar29 = local_84.HasExplicitObjectParameter;
          pcVar8 = this->First;
          pcVar12 = this->Last;
          local_94.NumElements = 0;
          local_94.Elements = (Node **)0x0;
          if ((pcVar8 == pcVar12) || (*pcVar8 != 'v')) {
            ppBVar28 = &(this->ASTAllocator).Alloc.BlockList;
                    /* Unresolved local var: size_t ParamsBegin@[???] */
            iVar23 = (int)(this->Names).Last - (int)(this->Names).First;
            do {
                    /* Unresolved local var: Node * Ty@[???]
                       Unresolved local var: bool IsFirstParam@[???] */
              pNVar27 = parseType(this);
              if (pNVar27 == (Node *)0x0) goto LAB_0002670c;
              ppNVar14 = (this->Names).Last;
              if ((iVar23 == (int)ppNVar14 - (int)(this->Names).First) && (bVar29 != false)) {
                pBVar22 = *ppBVar28;
                sVar25 = pBVar22->Current;
                if (sVar25 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
                  pBVar10 = malloc(0x1000);
                  if (pBVar10 == (BlockMeta *)0x0) goto LAB_00026758;
                  sVar25 = 0;
                  pBVar10->Next = pBVar22;
                  pBVar10->Current = 0;
                  *ppBVar28 = pBVar10;
                  pBVar22 = pBVar10;
                }
                pBVar22->Current = sVar25 + 0x10;
                pNVar9 = (Node *)((int)&pBVar22[1].Next + sVar25);
                pNVar9->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_00055564;
                uVar2 = *(ushort *)((int)&pBVar22[1].Current + sVar25 + 1);
                *(undefined1 *)((int)&pBVar22[1].Current + sVar25) = 0x57;
                *(ushort *)((int)&pBVar22[1].Current + sVar25 + 1) = uVar2 & 0xf000 | 0x540;
                ppNVar14 = (this->Names).Last;
                *(Node **)((int)&pBVar22[2].Next + sVar25) = pNVar27;
                pNVar27 = pNVar9;
              }
              if (ppNVar14 == (this->Names).Cap) {
                ppNVar20 = (this->Names).First;
                    /* Unresolved local var: size_t S@[???] */
                uVar26 = (int)ppNVar14 - (int)ppNVar20;
                if (ppNVar20 == (this->Names).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
                  ppNVar14 = malloc(uVar26 * 2);
                  if (ppNVar14 == (Node **)0x0) {
LAB_00026754:
                    /* WARNING: Subroutine does not return */
                    abort();
                  }
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg7(r7): 0; DW_OP_lit2; DW_OP_shra;
                       DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg7(r7): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
                  memmoveFast((____u8)ppNVar14,(____u8)ppNVar20,uVar26);
                  (this->Names).First = ppNVar14;
                }
                else {
                  ppNVar14 = realloc(ppNVar20,uVar26 * 2);
                  (this->Names).First = ppNVar14;
                  if (ppNVar14 == (Node **)0x0) goto LAB_00026754;
                }
                (this->Names).Cap = ppNVar14 + ((int)uVar26 >> 1);
                ppNVar14 = (Node **)((int)ppNVar14 + uVar26);
              }
              pbVar5 = (byte *)this->First;
              pbVar11 = (byte *)this->Last;
              *ppNVar14 = pNVar27;
              (this->Names).Last = ppNVar14 + 1;
              if (pbVar11 == pbVar5) goto LAB_00026510;
              uVar19 = (uint)*pbVar5;
              uVar13 = uVar19 - 0x45;
              if (((uVar13 < 0x1b) && ((1 << (uVar13 & 0xff) & 0x4001001U) != 0)) ||
                 (uVar19 == 0x2e)) goto LAB_00026510;
            } while( true );
          }
          pcVar8 = pcVar8 + 1;
          this->First = pcVar8;
          goto LAB_00026524;
        }
      }
      else {
                    /* Unresolved local var: size_t BeforeArgs@[???] */
        ppNVar14 = (this->Names).First;
        ppNVar20 = (this->Names).Last;
        puVar21 = puVar21 + 0xd;
        this->First = (char *)puVar21;
        while( true ) {
          if ((puVar21 != puVar24) && (*puVar21 == 0x45)) {
            this->First = (char *)(puVar21 + 1);
            popTrailingNodeArray(&local_94,this,(int)ppNVar20 - (int)ppNVar14 >> 2);
            local_8c = make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>
                                 (this,&local_94);
            goto LAB_00025eec;
          }
          pNVar27 = parseTemplateArg(this);
          if (pNVar27 == (Node *)0x0) break;
          ppNVar15 = (this->Names).Last;
          if (ppNVar15 == (this->Names).Cap) {
            src = (this->Names).First;
            uVar26 = (int)ppNVar15 - (int)src;
            if (src == (this->Names).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
              dest = malloc(uVar26 * 2);
              if (dest == (Node **)0x0) goto LAB_00026754;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg7(r7): 0; DW_OP_lit2; DW_OP_shra;
                       DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg7(r7): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
              memmoveFast((____u8)dest,(____u8)src,uVar26);
              (this->Names).First = dest;
            }
            else {
                    /* Unresolved local var: Node * Arg@[???]
                       Unresolved local var: size_t S@[???] */
              dest = realloc(src,uVar26 * 2);
              (this->Names).First = dest;
              if (dest == (Node **)0x0) goto LAB_00026754;
            }
            ppNVar15 = (Node **)((int)dest + uVar26);
            (this->Names).Cap = dest + ((int)uVar26 >> 1);
          }
          puVar21 = (u8 *)this->First;
          puVar24 = (u8 *)this->Last;
          *ppNVar15 = pNVar27;
          (this->Names).Last = ppNVar15 + 1;
        }
      }
    }
LAB_0002670c:
    pNVar27 = (Node *)0x0;
    goto LAB_00026710;
  }
  if (*pbVar5 == 0x47) {
    pNVar27 = (Node *)0x0;
    if ((uint)((int)pbVar11 - (int)pbVar5) < 2) goto LAB_00026710;
    bVar1 = pbVar5[1];
    if (bVar1 == 0x49) {
                    /* Unresolved local var: ModuleName * Module@[???] */
      this->First = (char *)(pbVar5 + 2);
      local_84._0_4_ = (ModuleName *)0x0;
      bVar29 = parseModuleNameOpt(this,(ModuleName **)&local_84);
      uVar3 = local_84._0_4_;
      if ((bVar29) || ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0)) goto LAB_00026710;
      ppBVar28 = &(this->ASTAllocator).Alloc.BlockList;
      pBVar22 = *ppBVar28;
      sVar25 = pBVar22->Current;
      if (sVar25 - 0xfd8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pBVar10 = malloc(0x1000);
        if (pBVar10 == (BlockMeta *)0x0) {
LAB_00026758:
                    /* WARNING: Subroutine does not return */
          std::terminate();
        }
        sVar25 = 0;
        *ppBVar28 = pBVar10;
        pBVar10->Next = pBVar22;
        pBVar10->Current = 0;
        pBVar22 = pBVar10;
      }
      pBVar22->Current = sVar25 + 0x20;
      pNVar27 = (Node *)((int)&pBVar22[1].Next + sVar25);
      pNVar27->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_00054374;
      *(undefined1 *)((int)&pBVar22[1].Current + sVar25) = 0x15;
      uVar2 = *(ushort *)((int)&pBVar22[1].Current + sVar25 + 1);
      *(char **)((int)&pBVar22[2].Next + sVar25) = "initializer for module ";
      *(undefined4 *)((int)&pBVar22[2].Current + sVar25) = 0x17;
      *(undefined4 *)((int)&pBVar22[3].Next + sVar25) = uVar3;
    }
    else {
      if (bVar1 == 0x52) {
        this->First = (char *)(pbVar5 + 2);
        local_84._0_4_ = parseName(this,(NameState *)0x0);
        if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_00026710;
        pbVar5 = (byte *)this->First;
        pbVar11 = (byte *)this->Last;
        bVar29 = true;
        ppNVar14 = extraout_r2;
        if ((pbVar11 != pbVar5) && (ppNVar14 = (Node **)(uint)*pbVar5, (Node **)0x2f < ppNVar14)) {
          bVar30 = (Node **)0x39 < ppNVar14;
          bVar4 = ppNVar14 == (Node **)0x3a;
          if (bVar30) {
            ppNVar14 = (Node **)((int)ppNVar14 - 0x41);
            bVar4 = ppNVar14 == (Node **)0x19;
          }
          if ((!bVar30 || ppNVar14 < (Node **)0x19) || bVar4) {
            bVar29 = false;
            do {
              ppNVar14 = (Node **)(uint)*pbVar5;
              if (ppNVar14 < (Node **)0x30) break;
              bVar30 = (Node **)0x39 < ppNVar14;
              bVar4 = ppNVar14 == (Node **)0x3a;
              if (bVar30) {
                ppNVar14 = (Node **)((int)ppNVar14 - 0x41);
                bVar4 = ppNVar14 == (Node **)0x19;
              }
              if ((bVar30 && (Node **)0x18 < ppNVar14) && !bVar4) break;
              pbVar5 = pbVar5 + 1;
              this->First = (char *)pbVar5;
            } while (pbVar5 != pbVar11);
          }
        }
        if ((pbVar5 == pbVar11) || (ppNVar14 = (Node **)(uint)*pbVar5, ppNVar14 != (Node **)0x5f)) {
          if (!bVar29) goto LAB_00026710;
        }
        else {
          this->First = (char *)(pbVar5 + 1);
        }
        pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[25],_(anonymous_namespace)::itanium_demangle::Node_*&>
                            (this,(char (*) [25])&local_84.CtorDtorConversion,ppNVar14);
        goto LAB_000265a0;
      }
      if (bVar1 != 0x56) goto LAB_00026710;
                    /* Unresolved local var: Node * Name@[???] */
      this->First = (char *)(pbVar5 + 2);
      pNVar9 = parseName(this,(NameState *)0x0);
      if (pNVar9 == (Node *)0x0) goto LAB_00026710;
      ppBVar28 = &(this->ASTAllocator).Alloc.BlockList;
      pBVar22 = *ppBVar28;
      sVar25 = pBVar22->Current;
      if (sVar25 - 0xfd8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pBVar10 = malloc(0x1000);
        if (pBVar10 == (BlockMeta *)0x0) goto LAB_00026758;
        *ppBVar28 = pBVar10;
        sVar25 = 0;
        pBVar10->Next = pBVar22;
        pBVar10->Current = 0;
        pBVar22 = pBVar10;
      }
      pBVar22->Current = sVar25 + 0x20;
      pNVar27 = (Node *)((int)&pBVar22[1].Next + sVar25);
      pNVar27->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_00054374;
      *(undefined1 *)((int)&pBVar22[1].Current + sVar25) = 0x15;
      uVar2 = *(ushort *)((int)&pBVar22[1].Current + sVar25 + 1);
      *(Node **)((int)&pBVar22[3].Next + sVar25) = pNVar9;
      *(char **)((int)&pBVar22[2].Next + sVar25) = "guard variable for ";
      *(undefined4 *)((int)&pBVar22[2].Current + sVar25) = 0x13;
    }
    *(ushort *)&pNVar27->field_0x5 = uVar2 & 0xf000 | 0x540;
    goto LAB_00026710;
  }
  if (*pbVar5 != 0x54) goto LAB_00025de0;
  if ((uint)((int)pbVar11 - (int)pbVar5) < 2) {
switchD_00025d24_caseD_42:
                    /* Unresolved local var: Node * BaseEncoding@[DW_OP_breg13(sp): +60]
                       Unresolved local var: bool IsVirt@[???] */
    pbVar5 = pbVar5 + 1;
    this->First = (char *)pbVar5;
    bVar29 = pbVar11 != pbVar5;
    if (bVar29) {
      pbVar5 = (byte *)(uint)*pbVar5;
    }
    pNVar27 = (Node *)0x0;
    bVar4 = parseCallOffset(this);
    if (bVar4) goto LAB_00026710;
    local_84._0_4_ = parseEncoding(this,ParseParams_00);
    if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_00026710;
    if (bVar29 && pbVar5 == (byte *)0x76) {
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[18],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [18])&local_84.CtorDtorConversion,args_1_00);
    }
    else {
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[22],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [22])&local_84.CtorDtorConversion,args_1_00);
    }
  }
  else {
    switch(pbVar5[1]) {
    case 0x41:
                    /* Unresolved local var: Node * Arg@[DW_OP_breg13(sp): +60] */
      this->First = (char *)(pbVar5 + 2);
      local_84._0_4_ = parseTemplateArg(this);
      if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_0002670c;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[31],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [31])&local_84.CtorDtorConversion,args_1);
                    /* Unresolved local var: Node * Name@[DW_OP_breg13(sp): +60]
                       Unresolved local var: bool ParsedSeqId@[???] */
      break;
    default:
      goto switchD_00025d24_caseD_42;
    case 0x43:
                    /* Unresolved local var: Node * FirstType@[DW_OP_breg13(sp): +44]
                       Unresolved local var: Node * SecondType@[DW_OP_breg13(sp): +60] */
      this->First = (char *)(pbVar5 + 2);
      local_94.Elements = (Node **)parseType(this);
      pNVar27 = (Node *)0x0;
      if ((Node *)local_94.Elements == (Node *)0x0) goto LAB_00026710;
      parseNumber((string_view *)&local_84,this,true);
      pcVar8 = (char *)0x0;
      pcVar12 = extraout_r1;
      if (local_84.CVQualifiers != QualNone) {
        pcVar8 = this->First;
        pcVar12 = this->Last;
      }
      if ((local_84.CVQualifiers == QualNone || pcVar8 == pcVar12) || (*pcVar8 != '_'))
      goto LAB_00026710;
      this->First = pcVar8 + 1;
      local_84._0_4_ = parseType(this);
      if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_00026710;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::CtorVtableSpecialName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(Node **)&local_84,(Node **)&local_94);
                    /* Unresolved local var: Node * Name@[DW_OP_breg13(sp): +60] */
      break;
    case 0x48:
                    /* Unresolved local var: Node * Name@[DW_OP_breg13(sp): +60] */
      this->First = (char *)(pbVar5 + 2);
      pNVar27 = (Node *)0x0;
      local_84._0_4_ = parseName(this,(NameState *)0x0);
      if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_00026710;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[41],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [41])&local_84.CtorDtorConversion,args_1_01);
      break;
    case 0x49:
                    /* Unresolved local var: Node * Ty@[DW_OP_breg13(sp): +60] */
      this->First = (char *)(pbVar5 + 2);
      local_84._0_4_ = parseType(this);
      if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_0002670c;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[14],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [14])&local_84.CtorDtorConversion,args_1_04);
      break;
    case 0x53:
                    /* Unresolved local var: Node * Ty@[DW_OP_breg13(sp): +60] */
      this->First = (char *)(pbVar5 + 2);
      local_84._0_4_ = parseType(this);
      if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_0002670c;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[19],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [19])&local_84.CtorDtorConversion,args_1_05);
      break;
    case 0x54:
                    /* Unresolved local var: Node * Ty@[DW_OP_breg13(sp): +60] */
      this->First = (char *)(pbVar5 + 2);
      local_84._0_4_ = parseType(this);
      if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_0002670c;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[9],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [9])&local_84.CtorDtorConversion,args_1_02);
      break;
    case 0x56:
                    /* Unresolved local var: Node * Ty@[DW_OP_breg13(sp): +60] */
      this->First = (char *)(pbVar5 + 2);
      local_84._0_4_ = parseType(this);
      if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_0002670c;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[12],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [12])&local_84.CtorDtorConversion,args_1_03);
      break;
    case 0x57:
      this->First = (char *)(pbVar5 + 2);
      pNVar27 = (Node *)0x0;
      local_84._0_4_ = parseName(this,(NameState *)0x0);
      if ((ModuleName *)local_84._0_4_ == (ModuleName *)0x0) goto LAB_00026710;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [34])"thread-local wrapper routine for ",
                           (Node **)&local_84);
      break;
    case 99:
                    /* Unresolved local var: Node * Encoding@[DW_OP_breg13(sp): +60] */
      this->First = (char *)(pbVar5 + 2);
      bVar29 = parseCallOffset(this);
      pNVar27 = (Node *)0x0;
      if (((bVar29) || (bVar29 = parseCallOffset(this), bVar29)) ||
         (local_84._0_4_ = parseEncoding(this,ParseParams_01),
         (ModuleName *)local_84._0_4_ == (ModuleName *)0x0)) goto LAB_00026710;
      pNVar27 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[27],_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (this,(char (*) [27])&local_84.CtorDtorConversion,args_1_06);
    }
  }
LAB_000265a0:
LAB_00026710:
  SaveTemplateParams::~SaveTemplateParams(&SStack_70);
  return pNVar27;
LAB_00026510:
  popTrailingNodeArray(&local_94,this,iVar23 >> 2);
  pcVar8 = this->First;
  pcVar12 = this->Last;
LAB_00026524:
  local_9c = (Node *)0x0;
  if ((pcVar8 != pcVar12) && (*pcVar8 == 'Q')) {
                    /* Unresolved local var: ScopedOverride<bool>
                       SaveIncompleteTemplateParameterTracking@[???] */
    bVar29 = this->HasIncompleteTemplateParameterTracking;
    this->First = pcVar8 + 1;
    this->HasIncompleteTemplateParameterTracking = true;
    local_9c = parseExpr(this);
    this->HasIncompleteTemplateParameterTracking = bVar29;
    if (local_9c == (Node *)0x0) goto LAB_0002670c;
  }
  pNVar27 = make<(anonymous_namespace)::itanium_demangle::FunctionEncoding,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::NodeArray_&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Qualifiers_&,_(anonymous_namespace)::itanium_demangle::FunctionRefQual_&>
                      (this,&local_98,&local_88,&local_94,&local_8c,&local_9c,
                       (Qualifiers *)((int)&local_84 + 4),(FunctionRefQual *)((int)&local_84 + 8));
  goto LAB_000265a0;
}

