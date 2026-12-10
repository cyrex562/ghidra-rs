
/* WARNING: Type propagation algorithm not settling */
/* DWARF original prototype: Node *
   parseEncoding(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, bool ParseParams) */

Node * __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseEncoding(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *this,bool ParseParams)

{
  byte bVar1;
  char cVar2;
  uint uVar3;
  undefined8 uVar4;
  bool bVar5;
  bool bVar6;
  Node *pNVar7;
  Node *pNVar8;
  BlockMeta *pBVar9;
  Node **ppNVar10;
  Node **__dest;
  bool ParseParams_00;
  bool ParseParams_01;
  Node **in_x2;
  ulong uVar11;
  char *pcVar12;
  byte *pbVar13;
  size_t sVar14;
  Node **ppNVar15;
  char *pcVar16;
  byte *pbVar17;
  ushort uVar18;
  ForwardTemplateReference **ppFVar19;
  char *pcVar20;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **ppPVar21;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *pPVar22;
  undefined8 uVar23;
  ForwardTemplateReference **ppFVar24;
  BlockMeta *pBVar25;
  size_t sVar26;
  Node **__ptr;
  Node **ppNVar27;
  long lVar28;
  string_view sVar29;
  Node *local_150;
  Node *local_148;
  NodeArray local_140;
  Node *local_130;
  Node *local_128;
  NameState local_120;
  SaveTemplateParams SStack_100;
  
                    /* Unresolved local var: SaveTemplateParams
                       SaveTemplateParamsScope@[DW_OP_breg31(sp): +80]
                       Unresolved local var: NameState NameInfo@[DW_OP_breg31(sp): +48]
                       Unresolved local var: Node * Name@[DW_OP_breg31(sp): +40]
                       Unresolved local var: Node * Attrs@[DW_OP_breg31(sp): +32]
                       Unresolved local var: Node * ReturnType@[DW_OP_breg31(sp): +8]
                       Unresolved local var: Node * Requires@[DW_OP_breg31(sp): 0]
                       Unresolved local var: NodeArray Params@[???]
                       Unresolved local var: anon_class_8_1_8991fb9c IsEndOfEncoding@[???] */
  SaveTemplateParams::SaveTemplateParams(&SStack_100,this);
  pcVar12 = this->First;
  pcVar16 = this->Last;
  if (pcVar16 == pcVar12) {
LAB_01024b44:
    local_120._0_8_ = ((ulong)local_120._0_8_ >> 0x10 & 0xffff) << 0x10;
    local_120.ForwardTemplateRefsBegin =
         (long)(this->ForwardTemplateRefs).Last - (long)(this->ForwardTemplateRefs).First >> 3;
    local_120.ReferenceQualifier = FrefQualNone;
    local_120.HasExplicitObjectParameter = false;
                    /* try { // try from 01024b6c to 01024b77 has its CatchHandler @ 010253f8 */
    pNVar7 = parseName(this,&local_120);
    local_128 = pNVar7;
    if (pNVar7 == (Node *)0x0) goto LAB_0102537c;
                    /* Unresolved local var: size_t I@[???]
                       Unresolved local var: size_t E@[???] */
    ppFVar19 = (this->ForwardTemplateRefs).First;
    uVar11 = (long)(this->ForwardTemplateRefs).Last - (long)ppFVar19 >> 3;
    lVar28 = uVar11 - local_120.ForwardTemplateRefsBegin;
    if (local_120.ForwardTemplateRefsBegin <= uVar11 && lVar28 != 0) {
      ppPVar21 = (this->TemplateParams).First;
                    /* Unresolved local var: size_t Idx@[???] */
      if ((ppPVar21 == (this->TemplateParams).Last) ||
         (pPVar22 = *ppPVar21,
         pPVar22 == (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0))
      goto LAB_01025378;
      ppNVar15 = pPVar22->First;
      ppNVar27 = pPVar22->Last;
      ppFVar24 = ppFVar19 + local_120.ForwardTemplateRefsBegin;
      do {
        uVar11 = (*ppFVar24)->Index;
        if ((ulong)((long)ppNVar27 - (long)ppNVar15 >> 3) <= uVar11) goto LAB_01025378;
        lVar28 = lVar28 + -1;
        (*ppFVar24)->Ref = ppNVar15[uVar11];
        ppFVar24 = ppFVar24 + 1;
      } while (lVar28 != 0);
    }
    pbVar13 = (byte *)this->First;
    pbVar17 = (byte *)this->Last;
    (this->ForwardTemplateRefs).Last = ppFVar19 + local_120.ForwardTemplateRefsBegin;
    if ((pbVar17 == pbVar13) ||
       ((*pbVar13 - 0x2e < 0x32 &&
        ((1L << ((ulong)(*pbVar13 - 0x2e) & 0x3f) & 0x2000000800001U) != 0)))) goto LAB_0102537c;
    local_130 = (Node *)0x0;
                    /* Unresolved local var: size_type __rlen@[???] */
    if (((ulong)((long)pbVar17 - (long)pbVar13) < 0xd) ||
       (*(long *)pbVar13 != 0x6c62616e65396155 || *(long *)(pbVar13 + 5) != 0x4966695f656c6261)) {
LAB_01024c68:
      local_148 = (Node *)0x0;
                    /* try { // try from 01024c7c to 01024c83 has its CatchHandler @ 010253e8 */
      if (((((ulong)local_120.CtorDtorConversion & 1) != 0) || ((local_120._0_8_ & 0x100) == 0)) ||
         (local_148 = parseType(this), local_148 != (Node *)0x0)) {
        bVar5 = local_120.HasExplicitObjectParameter;
        pcVar12 = this->First;
        pcVar16 = this->Last;
        local_140 = (NodeArray)ZEXT816(0);
        if ((pcVar12 == pcVar16) || (pcVar20 = pcVar12 + 1, *pcVar12 != 'v')) {
                    /* Unresolved local var: size_t ParamsBegin@[???] */
          lVar28 = (long)(this->Names).Last - (long)(this->Names).First;
          do {
                    /* Unresolved local var: Node * Ty@[???]
                       Unresolved local var: bool IsFirstParam@[???]
                       try { // try from 0102502c to 01025033 has its CatchHandler @ 010253ec */
            pNVar7 = parseType(this);
            if (pNVar7 == (Node *)0x0) goto LAB_01025378;
            ppNVar15 = (this->Names).Last;
            pNVar8 = pNVar7;
            if ((lVar28 == (long)ppNVar15 - (long)(this->Names).First) && (bVar5 != false)) {
              pBVar25 = (this->ASTAllocator).Alloc.BlockList;
              sVar14 = pBVar25->Current;
              pBVar9 = pBVar25;
              if (sVar14 - 0xfd0 < 0xfffffffffffff00f || sVar14 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
                pBVar9 = malloc(0x1000);
                if (pBVar9 == (BlockMeta *)0x0) goto LAB_010253d8;
                sVar14 = 0;
                pBVar9->Next = pBVar25;
                pBVar9->Current = 0;
                (this->ASTAllocator).Alloc.BlockList = pBVar9;
              }
              pBVar9->Current = sVar14 + 0x20;
              pNVar8 = (Node *)((long)&pBVar9[1].Next + sVar14);
              pNVar8->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_0105e498;
              uVar18 = *(ushort *)((long)&pBVar9[1].Current + sVar14 + 1);
              *(undefined1 *)((long)&pBVar9[1].Current + sVar14) = 0x57;
              *(Node **)((long)&pBVar9[2].Next + sVar14) = pNVar7;
              *(ushort *)((long)&pBVar9[1].Current + sVar14 + 1) = uVar18 & 0xf000 | 0x540;
              ppNVar15 = (this->Names).Last;
            }
            if (ppNVar15 == (this->Names).Cap) {
              ppNVar27 = (this->Names).First;
              sVar26 = (long)ppNVar15 - (long)ppNVar27;
                    /* Unresolved local var: size_t S@[DW_OP_breg22(x22): 0; DW_OP_lit3; DW_OP_shra;
                       DW_OP_stack_value] */
              if (ppNVar27 == (this->Names).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
                ppNVar10 = malloc(sVar26 * 2);
                if (ppNVar10 == (Node **)0x0) {
LAB_010253d4:
                    /* WARNING: Subroutine does not return */
                  abort();
                }
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg22(x22): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg22(x22): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value] */
                memmove(ppNVar10,ppNVar27,sVar26);
                (this->Names).First = ppNVar10;
              }
              else {
                ppNVar10 = realloc(ppNVar27,sVar26 * 2);
                (this->Names).First = ppNVar10;
                if (ppNVar10 == (Node **)0x0) goto LAB_010253d4;
              }
              ppNVar15 = (Node **)((long)ppNVar10 + sVar26);
              (this->Names).Cap = ppNVar10 + ((long)sVar26 >> 2);
            }
            *ppNVar15 = pNVar8;
            pbVar13 = (byte *)this->First;
            (this->Names).Last = ppNVar15 + 1;
          } while (((byte *)this->Last != pbVar13) &&
                  ((uVar3 = *pbVar13 - 0x2e, 0x31 < uVar3 ||
                   ((1L << ((ulong)uVar3 & 0x3f) & 0x2000800800001U) == 0))));
          local_140 = popTrailingNodeArray(this,lVar28 >> 3);
          pcVar20 = this->First;
          pcVar16 = this->Last;
        }
        else {
          this->First = pcVar20;
        }
        local_150 = (Node *)0x0;
        if ((pcVar20 != pcVar16) && (*pcVar20 == 'Q')) {
                    /* Unresolved local var: ScopedOverride<bool>
                       SaveIncompleteTemplateParameterTracking@[???] */
          bVar5 = this->HasIncompleteTemplateParameterTracking;
          this->First = pcVar20 + 1;
          this->HasIncompleteTemplateParameterTracking = true;
                    /* try { // try from 010251a8 to 010251af has its CatchHandler @ 010253dc */
          local_150 = parseExpr(this);
          this->HasIncompleteTemplateParameterTracking = bVar5;
          if (local_150 == (Node *)0x0) goto LAB_01025378;
        }
        pNVar7 = make<(anonymous_namespace)::itanium_demangle::FunctionEncoding,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::NodeArray_&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Qualifiers_&,_(anonymous_namespace)::itanium_demangle::FunctionRefQual_&>
                           (this,&local_148,&local_128,&local_140,&local_130,&local_150,
                            (Qualifiers *)((ulong)&local_120 | 4),
                            (FunctionRefQual *)((long)&local_120 + 8));
        goto LAB_010252b8;
      }
    }
    else {
                    /* Unresolved local var: size_t BeforeArgs@[???] */
      ppNVar15 = (this->Names).First;
      ppNVar27 = (this->Names).Last;
      pbVar13 = pbVar13 + 0xd;
      this->First = (char *)pbVar13;
      while( true ) {
        if ((pbVar13 != pbVar17) && (*pbVar13 == 0x45)) {
          this->First = (char *)(pbVar13 + 1);
          local_140 = popTrailingNodeArray(this,(long)ppNVar27 - (long)ppNVar15 >> 3);
          local_130 = make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>
                                (this,&local_140);
          goto LAB_01024c68;
        }
                    /* try { // try from 01025320 to 01025327 has its CatchHandler @ 010253f0 */
        pNVar7 = parseTemplateArg(this);
        if (pNVar7 == (Node *)0x0) break;
        ppNVar10 = (this->Names).Last;
        if (ppNVar10 == (this->Names).Cap) {
          __ptr = (this->Names).First;
          sVar26 = (long)ppNVar10 - (long)__ptr;
          if (__ptr == (this->Names).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
            __dest = malloc(sVar26 * 2);
            if (__dest == (Node **)0x0) goto LAB_010253d4;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg21(x21): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg21(x21): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value] */
            memmove(__dest,__ptr,sVar26);
            (this->Names).First = __dest;
          }
          else {
                    /* Unresolved local var: Node * Arg@[???]
                       Unresolved local var: size_t S@[???] */
            __dest = realloc(__ptr,sVar26 * 2);
            (this->Names).First = __dest;
            if (__dest == (Node **)0x0) goto LAB_010253d4;
          }
          ppNVar10 = (Node **)((long)__dest + sVar26);
          (this->Names).Cap = __dest + ((long)sVar26 >> 2);
        }
        *ppNVar10 = pNVar7;
        pbVar13 = (byte *)this->First;
        pbVar17 = (byte *)this->Last;
        (this->Names).Last = ppNVar10 + 1;
      }
    }
    goto LAB_01025378;
  }
  if (*pcVar12 == 'G') {
    if ((ulong)((long)pcVar16 - (long)pcVar12) < 2) goto LAB_01025378;
    cVar2 = pcVar12[1];
    if (cVar2 == 'I') {
                    /* Unresolved local var: ModuleName * Module@[???] */
      this->First = pcVar12 + 2;
      local_120._0_8_ = (ModuleName *)0x0;
      bVar5 = parseModuleNameOpt(this,(ModuleName **)&local_120);
      uVar4 = local_120._0_8_;
      pNVar7 = (Node *)0x0;
      if ((bVar5) || ((ModuleName *)local_120._0_8_ == (ModuleName *)0x0)) goto LAB_0102537c;
      pBVar25 = (this->ASTAllocator).Alloc.BlockList;
      sVar14 = pBVar25->Current;
      pBVar9 = pBVar25;
      if (sVar14 - 0xfc0 < 0xfffffffffffff00f || sVar14 == 0xffffffffffffffcf) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pBVar9 = malloc(0x1000);
        if (pBVar9 == (BlockMeta *)0x0) {
LAB_010253d8:
                    /* WARNING: Subroutine does not return */
          std::terminate();
        }
        sVar14 = 0;
        pBVar9->Next = pBVar25;
        pBVar9->Current = 0;
        (this->ASTAllocator).Alloc.BlockList = pBVar9;
      }
      pBVar9->Current = sVar14 + 0x30;
      pNVar7 = (Node *)((long)&pBVar9[1].Next + sVar14);
      pNVar7->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_0105c0b8;
      uVar18 = *(ushort *)((long)&pBVar9[1].Current + sVar14 + 1);
      uVar23 = 0x17;
      *(undefined8 *)((long)&pBVar9[3].Next + sVar14) = uVar4;
      *(undefined1 *)((long)&pBVar9[1].Current + sVar14) = 0x15;
      pcVar12 = "initializer for module ";
LAB_01024f28:
      pNVar7[1]._vptr_Node = (_func_int **)pcVar12;
      *(undefined8 *)&pNVar7[1].K = uVar23;
      *(ushort *)&pNVar7->field_0x9 = uVar18 & 0xf000 | 0x540;
      goto LAB_0102537c;
    }
    if (cVar2 == 'R') {
                    /* Unresolved local var: Node * Name@[DW_OP_breg31(sp): +48]
                       Unresolved local var: bool ParsedSeqId@[???] */
      this->First = pcVar12 + 2;
      local_120._0_8_ = parseName(this,(NameState *)0x0);
      if ((ModuleName *)local_120._0_8_ != (ModuleName *)0x0) {
        pbVar13 = (byte *)this->First;
        pbVar17 = (byte *)this->Last;
        if (((pbVar17 == pbVar13) || (bVar1 = *pbVar13, bVar1 < 0x30)) ||
           ((0x39 < bVar1 && (0x19 < bVar1 - 0x41)))) {
          bVar5 = true;
          if (pbVar13 != pbVar17) goto LAB_01024e34;
LAB_01024e84:
          if (!bVar5) goto LAB_01025378;
        }
        else {
          do {
            bVar1 = *pbVar13;
            if ((bVar1 < 0x30) || ((0x39 < bVar1 && (0x19 < bVar1 - 0x41)))) break;
            pbVar13 = pbVar13 + 1;
            this->First = (char *)pbVar13;
          } while (pbVar13 != pbVar17);
          bVar5 = false;
          if (pbVar13 == pbVar17) goto LAB_01024e84;
LAB_01024e34:
          if (*pbVar13 != 0x5f) goto LAB_01024e84;
          this->First = (char *)(pbVar13 + 1);
        }
        pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[25],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (this,(char (*) [25])&local_120.CtorDtorConversion,in_x2);
        goto LAB_010252b8;
      }
    }
    else if (cVar2 == 'V') {
                    /* Unresolved local var: Node * Name@[???] */
      this->First = pcVar12 + 2;
                    /* try { // try from 01024cdc to 01024fe3 has its CatchHandler @ 010253f4 */
      pNVar8 = parseName(this,(NameState *)0x0);
      if (pNVar8 != (Node *)0x0) {
        pBVar25 = (this->ASTAllocator).Alloc.BlockList;
        sVar14 = pBVar25->Current;
        pBVar9 = pBVar25;
        if (sVar14 - 0xfc0 < 0xfffffffffffff00f || sVar14 == 0xffffffffffffffcf) {
                    /* Unresolved local var: char * NewMeta@[???] */
          pBVar9 = malloc(0x1000);
          if (pBVar9 == (BlockMeta *)0x0) goto LAB_010253d8;
          sVar14 = 0;
          pBVar9->Next = pBVar25;
          pBVar9->Current = 0;
          (this->ASTAllocator).Alloc.BlockList = pBVar9;
        }
        pBVar9->Current = sVar14 + 0x30;
        pNVar7 = (Node *)((long)&pBVar9[1].Next + sVar14);
        pNVar7->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_0105c0b8;
        uVar18 = *(ushort *)((long)&pBVar9[1].Current + sVar14 + 1);
        uVar23 = 0x13;
        *(Node **)((long)&pBVar9[3].Next + sVar14) = pNVar8;
        *(undefined1 *)((long)&pBVar9[1].Current + sVar14) = 0x15;
        pcVar12 = "guard variable for ";
        goto LAB_01024f28;
      }
    }
LAB_01025378:
    pNVar7 = (Node *)0x0;
  }
  else {
    if (*pcVar12 != 'T') goto LAB_01024b44;
    if ((ulong)((long)pcVar16 - (long)pcVar12) < 2) {
LAB_01024fac:
                    /* Unresolved local var: Node * BaseEncoding@[DW_OP_breg31(sp): +48]
                       Unresolved local var: bool IsVirt@[???] */
      pcVar12 = pcVar12 + 1;
      this->First = pcVar12;
      if (pcVar16 == pcVar12) {
        bVar5 = false;
      }
      else {
        bVar5 = *pcVar12 == 'v';
      }
      bVar6 = parseCallOffset(this);
      if ((!bVar6) &&
         (local_120._0_8_ = parseEncoding(this,ParseParams_01),
         (ModuleName *)local_120._0_8_ != (ModuleName *)0x0)) {
        if (bVar5) {
          pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[18],_(anonymous_namespace)::itanium_demangle::Node_*&>
                             (this,(char (*) [18])&local_120.CtorDtorConversion,in_x2);
        }
        else {
          pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[22],_(anonymous_namespace)::itanium_demangle::Node_*&>
                             (this,(char (*) [22])&local_120.CtorDtorConversion,in_x2);
        }
        goto LAB_010252b8;
      }
      goto LAB_01025378;
    }
    bVar1 = pcVar12[1];
    if (bVar1 < 0x53) {
      if (bVar1 < 0x48) {
        if (bVar1 == 0x41) {
                    /* Unresolved local var: Node * Arg@[DW_OP_breg31(sp): +48] */
          this->First = pcVar12 + 2;
                    /* try { // try from 010251ec to 0102529b has its CatchHandler @ 010253f4 */
          local_120._0_8_ = parseTemplateArg(this);
          if ((ModuleName *)local_120._0_8_ != (ModuleName *)0x0) {
            pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[31],_(anonymous_namespace)::itanium_demangle::Node_*&>
                               (this,(char (*) [31])&local_120.CtorDtorConversion,in_x2);
            goto LAB_010252b8;
          }
        }
        else {
          if (bVar1 != 0x43) goto LAB_01024fac;
                    /* Unresolved local var: Node * FirstType@[DW_OP_breg31(sp): +48]
                       Unresolved local var: Node * SecondType@[DW_OP_breg31(sp): +16] */
          this->First = pcVar12 + 2;
          local_120._0_8_ = parseType(this);
          if (((((ModuleName *)local_120._0_8_ != (ModuleName *)0x0) &&
               (sVar29 = parseNumber(this,true), sVar29.__size_ != 0)) &&
              (pcVar12 = this->First, pcVar12 != this->Last)) && (*pcVar12 == '_')) {
            this->First = pcVar12 + 1;
            pNVar7 = parseType(this);
            local_140.Elements = (Node **)pNVar7;
            if (pNVar7 != (Node *)0x0) {
              pNVar7 = make<(anonymous_namespace)::itanium_demangle::CtorVtableSpecialName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                                 (this,(Node **)&local_140,(Node **)&local_120);
                    /* Unresolved local var: Node * Name@[DW_OP_breg31(sp): +48] */
              goto LAB_010252b8;
            }
          }
        }
        goto LAB_01025378;
      }
      if (bVar1 == 0x48) {
                    /* Unresolved local var: Node * Name@[DW_OP_breg31(sp): +48] */
        this->First = pcVar12 + 2;
        local_120._0_8_ = parseName(this,(NameState *)0x0);
        if ((ModuleName *)local_120._0_8_ == (ModuleName *)0x0) goto LAB_01025378;
        pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[41],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (this,(char (*) [41])&local_120.CtorDtorConversion,in_x2);
      }
      else {
        if (bVar1 != 0x49) goto LAB_01024fac;
                    /* Unresolved local var: Node * Ty@[DW_OP_breg31(sp): +48] */
        this->First = pcVar12 + 2;
        local_120._0_8_ = parseType(this);
        if ((ModuleName *)local_120._0_8_ == (ModuleName *)0x0) goto LAB_01025378;
        pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[14],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (this,(char (*) [14])&local_120.CtorDtorConversion,in_x2);
      }
    }
    else if (bVar1 < 0x56) {
      if (bVar1 == 0x53) {
                    /* Unresolved local var: Node * Ty@[DW_OP_breg31(sp): +48] */
        this->First = pcVar12 + 2;
        local_120._0_8_ = parseType(this);
        if ((ModuleName *)local_120._0_8_ == (ModuleName *)0x0) goto LAB_01025378;
        pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[19],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (this,(char (*) [19])&local_120.CtorDtorConversion,in_x2);
      }
      else {
        if (bVar1 != 0x54) goto LAB_01024fac;
                    /* Unresolved local var: Node * Ty@[DW_OP_breg31(sp): +48] */
        this->First = pcVar12 + 2;
        local_120._0_8_ = parseType(this);
        if ((ModuleName *)local_120._0_8_ == (ModuleName *)0x0) goto LAB_01025378;
        pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[9],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (this,(char (*) [9])&local_120.CtorDtorConversion,in_x2);
      }
    }
    else if (bVar1 == 0x56) {
                    /* Unresolved local var: Node * Ty@[DW_OP_breg31(sp): +48] */
      this->First = pcVar12 + 2;
      local_120._0_8_ = parseType(this);
      if ((ModuleName *)local_120._0_8_ == (ModuleName *)0x0) goto LAB_01025378;
      pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[12],_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,(char (*) [12])&local_120.CtorDtorConversion,in_x2);
    }
    else if (bVar1 == 0x57) {
      this->First = pcVar12 + 2;
      local_120._0_8_ = parseName(this,(NameState *)0x0);
      if ((ModuleName *)local_120._0_8_ == (ModuleName *)0x0) goto LAB_01025378;
      pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,(char (*) [34])"thread-local wrapper routine for ",
                          (Node **)&local_120);
    }
    else {
      if (bVar1 != 99) goto LAB_01024fac;
                    /* Unresolved local var: Node * Encoding@[DW_OP_breg31(sp): +48] */
      this->First = pcVar12 + 2;
      bVar5 = parseCallOffset(this);
                    /* try { // try from 01024b24 to 01024b2b has its CatchHandler @ 010253f4 */
      if (((bVar5) || (bVar5 = parseCallOffset(this), bVar5)) ||
         (local_120._0_8_ = parseEncoding(this,ParseParams_00),
         (ModuleName *)local_120._0_8_ == (ModuleName *)0x0)) goto LAB_01025378;
      pNVar7 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[27],_(anonymous_namespace)::itanium_demangle::Node_*&>
                         (this,(char (*) [27])&local_120.CtorDtorConversion,in_x2);
    }
LAB_010252b8:
  }
LAB_0102537c:
  SaveTemplateParams::~SaveTemplateParams(&SStack_100);
  return pNVar7;
}

