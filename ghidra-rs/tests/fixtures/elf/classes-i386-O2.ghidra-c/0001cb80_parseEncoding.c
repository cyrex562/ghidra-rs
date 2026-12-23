
/* WARNING: Variable defined which should be unmapped: SaveTemplateParamsScope */
/* DWARF original prototype: Node *
   parseEncoding(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, bool ParseParams) */

Node * __thiscall
anon_unknown.dwarf_332d::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseEncoding(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *this,bool ParseParams)

{
  char cVar1;
  byte bVar2;
  undefined1 uVar3;
  int iVar4;
  int iVar5;
  undefined4 uVar6;
  bool bVar7;
  _func_int **pp_Var8;
  _func_int **pp_Var9;
  Node *pNVar10;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *pAVar11;
  uint uVar12;
  Node *in_ECX;
  _func_int *p_Var13;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *pAVar14;
  uint uVar15;
  int iVar16;
  Node **ppNVar17;
  bool bVar18;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *in_stack_ffffff44;
  char *in_stack_ffffff48;
  Node **in_stack_ffffff4c;
  Qualifiers *in_stack_ffffff5c;
  SaveTemplateParams SaveTemplateParamsScope;
  Node *Name;
  Node *Attrs;
  Node *ReturnType;
  Node *Requires;
  Node *FirstType;
  Node *local_40;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *local_3c;
  Node *local_38;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *local_34;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *local_30;
  NameState NameInfo;
  Node *local_14;
  
                    /* Unresolved local var: NodeArray Params@[???]
                       Unresolved local var: anon_class_4_1_8991fb9c IsEndOfEncoding@[???] */
  SaveTemplateParams::SaveTemplateParams
            ((SaveTemplateParams *)in_stack_ffffff44,
             (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)in_stack_ffffff48);
  pp_Var9 = in_ECX->_vptr_Node;
  pp_Var8 = *(_func_int ***)&in_ECX->K;
  if (pp_Var8 == pp_Var9) {
LAB_0001cc19:
    NameInfo._0_4_ = NameInfo._0_4_ & 0xffff0000;
    NameInfo.CVQualifiers = QualNone;
    NameInfo.ReferenceQualifier = FrefQualNone;
    NameInfo.ForwardTemplateRefsBegin = *(int *)&in_ECX[0x2d].K - (int)in_ECX[0x2d]._vptr_Node >> 2;
    NameInfo.HasExplicitObjectParameter = false;
                    /* try { // try from 0001cc40 to 0001cc49 has its CatchHandler @ 0001d4f7 */
    Name = parseName(in_stack_ffffff44,(NameState *)in_stack_ffffff48);
    if (Name == (Node *)0x0) {
LAB_0001d48f:
      local_14 = (Node *)0x0;
      goto LAB_0001d499;
    }
                    /* Unresolved local var: size_t I@[???]
                       Unresolved local var: size_t E@[???] */
    local_30 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)in_ECX[0x2d]._vptr_Node;
    uVar15 = *(int *)&in_ECX[0x2d].K - (int)local_30 >> 2;
    local_34 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)NameInfo.ForwardTemplateRefsBegin;
    iVar16 = uVar15 - NameInfo.ForwardTemplateRefsBegin;
    local_38 = in_ECX;
    if (!(uVar15 < NameInfo.ForwardTemplateRefsBegin || iVar16 == 0)) {
                    /* Unresolved local var: size_t Idx@[???] */
      if ((*(_func_int ***)&in_ECX[0x29].K == in_ECX[0x2a]._vptr_Node) ||
         (p_Var13 = **(_func_int ***)&in_ECX[0x29].K, p_Var13 == (_func_int *)0x0)) {
LAB_0001ce68:
        local_14 = (Node *)0x0;
        goto LAB_0001d499;
      }
      iVar4 = *(int *)p_Var13;
      iVar5 = *(int *)(p_Var13 + 4);
      ppNVar17 = (local_30->Names).Inline + (NameInfo.ForwardTemplateRefsBegin - 5);
      do {
        pp_Var9 = (*ppNVar17)[1]._vptr_Node;
        if ((_func_int **)(iVar5 - iVar4 >> 2) <= pp_Var9) goto LAB_0001ce68;
        *(undefined4 *)&(*ppNVar17)[1].K = *(undefined4 *)(iVar4 + (int)pp_Var9 * 4);
        ppNVar17 = ppNVar17 + 1;
        iVar16 = iVar16 + -1;
      } while (iVar16 != 0);
    }
    *(Node ***)&in_ECX[0x2d].K = (local_30->Names).Inline + (NameInfo.ForwardTemplateRefsBegin - 5);
    pAVar11 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
               *)in_ECX->_vptr_Node;
    pAVar14 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                **)&in_ECX->K;
    local_14 = Name;
    if ((((pAVar14 == pAVar11) || (cVar1 = *(char *)&pAVar11->First, cVar1 == '.')) ||
        (cVar1 == 'E')) || (cVar1 == '_')) goto LAB_0001d499;
    Attrs = (Node *)0x0;
    if (0xc < (uint)((int)pAVar14 - (int)pAVar11)) {
                    /* Unresolved local var: size_type __rlen@[???]
                       Unresolved local var: intptr_t __retval@[???] */
      in_stack_ffffff48 = "Ua9enable_ifI";
      in_stack_ffffff4c = (Node **)0xd;
      in_stack_ffffff44 = pAVar11;
      iVar16 = bcmp(pAVar11,"Ua9enable_ifI",0xd);
      if (iVar16 == 0) {
        pAVar11 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)((int)&(pAVar11->Names).Last + 1);
        in_ECX->_vptr_Node = (_func_int **)pAVar11;
                    /* Unresolved local var: size_t BeforeArgs@[???] */
        local_30 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)(*(int *)&in_ECX[1].K - (int)in_ECX[1]._vptr_Node >> 2);
        local_34 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)&in_ECX[2].K;
        while( true ) {
          if ((pAVar11 != pAVar14) && (*(char *)&pAVar11->First == 'E')) {
            in_ECX->_vptr_Node = (_func_int **)((int)&pAVar11->First + 1);
            in_stack_ffffff44 = local_30;
            popTrailingNodeArray
                      ((NodeArray *)local_30,
                       (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                        *)in_stack_ffffff48,(size_t)in_stack_ffffff4c);
            Attrs = make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>
                              (in_stack_ffffff44,(NodeArray *)in_stack_ffffff48);
            goto LAB_0001cd3f;
          }
                    /* try { // try from 0001d43f to 0001d445 has its CatchHandler @ 0001d4f3 */
          pNVar10 = parseTemplateArg(in_stack_ffffff44);
          if (pNVar10 == (Node *)0x0) break;
          pp_Var9 = *(_func_int ***)&in_ECX[1].K;
          if (pp_Var9 == in_ECX[2]._vptr_Node) {
            in_stack_ffffff44 =
                 (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  *)in_ECX[1]._vptr_Node;
            ppNVar17 = (Node **)((int)pp_Var9 - (int)in_stack_ffffff44);
            in_stack_ffffff48 = (char *)((int)ppNVar17 * 2);
            if (in_stack_ffffff44 == local_34) {
                    /* Unresolved local var: Node * * Tmp@[???] */
              pAVar11 = malloc((size_t)in_stack_ffffff48);
              if (pAVar11 ==
                  (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) goto LAB_0001d4d7;
              pAVar14 = pAVar11;
              in_stack_ffffff48 = (char *)in_stack_ffffff44;
              in_stack_ffffff4c = ppNVar17;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __result@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg7(EDI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg7(EDI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
              memmove(pAVar11,in_stack_ffffff44,(size_t)ppNVar17);
              local_38[1]._vptr_Node = (_func_int **)pAVar11;
              in_ECX = local_38;
              in_stack_ffffff44 = pAVar14;
            }
            else {
                    /* Unresolved local var: Node * Arg@[???]
                       Unresolved local var: size_t S@[???] */
              pAVar11 = realloc(in_stack_ffffff44,(size_t)in_stack_ffffff48);
              in_ECX[1]._vptr_Node = (_func_int **)pAVar11;
              if (pAVar11 ==
                  (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) goto LAB_0001d4d7;
            }
            pp_Var9 = (_func_int **)((int)pAVar11 + (int)ppNVar17);
            in_ECX[2]._vptr_Node =
                 (_func_int **)((pAVar11->Names).Inline + ((int)ppNVar17 >> 1) + -5);
          }
          *(_func_int ***)&in_ECX[1].K = pp_Var9 + 1;
          *pp_Var9 = (_func_int *)pNVar10;
          pAVar11 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                     *)in_ECX->_vptr_Node;
          pAVar14 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      **)&in_ECX->K;
        }
        goto LAB_0001d48f;
      }
    }
LAB_0001cd3f:
    ReturnType = (Node *)0x0;
                    /* try { // try from 0001cd52 to 0001cd58 has its CatchHandler @ 0001d4ef */
    if (((NameInfo.CtorDtorConversion != false) || (NameInfo.EndsWithTemplateArgs == false)) ||
       (ReturnType = parseType(in_stack_ffffff44), ReturnType != (Node *)0x0)) {
      FirstType = (Node *)0x0;
      local_40 = (Node *)0x0;
      pp_Var8 = in_ECX->_vptr_Node;
      pp_Var9 = *(_func_int ***)&in_ECX->K;
      if ((pp_Var8 == pp_Var9) || (*(char *)pp_Var8 != 'v')) {
                    /* Unresolved local var: size_t ParamsBegin@[???] */
        local_38 = (Node *)(*(int *)&in_ECX[1].K - (int)in_ECX[1]._vptr_Node);
        local_30 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)((int)local_38 >> 2);
        local_34 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)CONCAT31(local_34._1_3_,NameInfo.HasExplicitObjectParameter);
        do {
                    /* Unresolved local var: Node * Ty@[???]
                       Unresolved local var: bool IsFirstParam@[???]
                       try { // try from 0001d043 to 0001d04b has its CatchHandler @ 0001d4f1 */
          pNVar10 = parseType(in_stack_ffffff44);
          if (pNVar10 == (Node *)0x0) goto LAB_0001d1fe;
          pp_Var9 = *(_func_int ***)&in_ECX[1].K;
          if ((local_38 == (Node *)((int)pp_Var9 - (int)in_ECX[1]._vptr_Node)) &&
             ((char)local_34 != '\0')) {
            pp_Var9 = in_ECX[0x233]._vptr_Node;
            p_Var13 = pp_Var9[1];
            pp_Var8 = pp_Var9;
            if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
              in_stack_ffffff44 =
                   (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)0x1000;
              pp_Var8 = malloc(0x1000);
              if (pp_Var8 == (_func_int **)0x0) goto LAB_0001d4dc;
              *pp_Var8 = (_func_int *)pp_Var9;
              pp_Var8[1] = (_func_int *)0x0;
              in_ECX[0x233]._vptr_Node = pp_Var8;
              p_Var13 = (_func_int *)0x0;
            }
            pp_Var8[1] = p_Var13 + 0x10;
            *(code *)((int)pp_Var8 + (int)(p_Var13 + 0xc)) = (code)0x57;
            *(ushort *)((int)pp_Var8 + (int)(p_Var13 + 0xd)) =
                 *(ushort *)((int)pp_Var8 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
            *(undefined ***)((int)pp_Var8 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003d9a4;
            *(Node **)((int)pp_Var8 + (int)(p_Var13 + 0x10)) = pNVar10;
            pNVar10 = (Node *)((int)pp_Var8 + (int)(p_Var13 + 8));
            pp_Var9 = *(_func_int ***)&in_ECX[1].K;
          }
          if (pp_Var9 == in_ECX[2]._vptr_Node) {
            in_stack_ffffff44 =
                 (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  *)in_ECX[1]._vptr_Node;
            ppNVar17 = (Node **)((int)pp_Var9 - (int)in_stack_ffffff44);
                    /* Unresolved local var: size_t S@[???] */
            in_stack_ffffff48 = (char *)((int)ppNVar17 * 2);
            if (in_stack_ffffff44 ==
                (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 *)&in_ECX[2].K) {
              local_3c = in_stack_ffffff44;
                    /* Unresolved local var: Node * * Tmp@[???] */
              in_stack_ffffff44 = malloc((size_t)in_stack_ffffff48);
              pAVar11 = local_3c;
              if (in_stack_ffffff44 ==
                  (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) {
LAB_0001d4d7:
                    /* WARNING: Subroutine does not return */
                abort();
              }
              in_stack_ffffff48 = (char *)local_3c;
              in_stack_ffffff4c = ppNVar17;
              local_3c = in_stack_ffffff44;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg7(EDI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg7(EDI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
              memmove(in_stack_ffffff44,pAVar11,(size_t)ppNVar17);
              in_ECX[1]._vptr_Node = (_func_int **)local_3c;
              pAVar11 = local_3c;
            }
            else {
              pAVar11 = realloc(in_stack_ffffff44,(size_t)in_stack_ffffff48);
              in_ECX[1]._vptr_Node = (_func_int **)pAVar11;
              if (pAVar11 ==
                  (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) goto LAB_0001d4d7;
            }
            pp_Var9 = (_func_int **)((int)pAVar11 + (int)ppNVar17);
            in_ECX[2]._vptr_Node =
                 (_func_int **)((pAVar11->Names).Inline + ((int)ppNVar17 >> 1) + -5);
          }
          *(_func_int ***)&in_ECX[1].K = pp_Var9 + 1;
          *pp_Var9 = (_func_int *)pNVar10;
          if (*(_func_int ***)&in_ECX->K == in_ECX->_vptr_Node) goto LAB_0001d178;
          uVar12 = (uint)*(byte *)in_ECX->_vptr_Node;
          uVar15 = uVar12 - 0x45;
          if (((uVar15 < 0x1b) && ((0x4001001U >> (uVar15 & 0x1f) & 1) != 0)) || (uVar12 == 0x2e))
          goto LAB_0001d178;
        } while( true );
      }
      pp_Var8 = (_func_int **)((int)pp_Var8 + 1);
      in_ECX->_vptr_Node = pp_Var8;
      goto LAB_0001d18d;
    }
LAB_0001d1fe:
    local_14 = (Node *)0x0;
    goto LAB_0001d499;
  }
  if (*(char *)pp_Var9 == 'G') {
    if ((uint)((int)pp_Var8 - (int)pp_Var9) < 2) {
      local_14 = (Node *)0x0;
    }
    else {
      cVar1 = *(char *)((int)pp_Var9 + 1);
      if (cVar1 == 'I') {
                    /* Unresolved local var: ModuleName * Module@[???] */
        in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
        NameInfo.CtorDtorConversion = false;
        NameInfo.EndsWithTemplateArgs = false;
        NameInfo._2_2_ = 0;
        bVar18 = parseModuleNameOpt(in_stack_ffffff44,(ModuleName **)in_stack_ffffff48);
        uVar6 = NameInfo._0_4_;
        local_14 = (Node *)0x0;
        if (NameInfo._0_4_ != 0 && !bVar18) {
          pp_Var9 = in_ECX[0x233]._vptr_Node;
          p_Var13 = pp_Var9[1];
          pp_Var8 = pp_Var9;
          if (p_Var13 + -0xfd8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
            in_stack_ffffff44 =
                 (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  *)0x1000;
            pp_Var8 = malloc(0x1000);
            if (pp_Var8 == (_func_int **)0x0) {
LAB_0001d4dc:
                    /* WARNING: Subroutine does not return */
              std::terminate();
            }
            *pp_Var8 = (_func_int *)pp_Var9;
            pp_Var8[1] = (_func_int *)0x0;
            in_ECX[0x233]._vptr_Node = pp_Var8;
            p_Var13 = (_func_int *)0x0;
          }
          pp_Var8[1] = p_Var13 + 0x20;
          *(code *)((int)pp_Var8 + (int)(p_Var13 + 0xc)) = (code)0x15;
          *(ushort *)((int)pp_Var8 + (int)(p_Var13 + 0xd)) =
               *(ushort *)((int)pp_Var8 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
          *(undefined ***)((int)pp_Var8 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c7b4;
          *(char **)((int)pp_Var8 + (int)(p_Var13 + 0x10)) = "initializer for module ";
          *(undefined4 *)((int)pp_Var8 + (int)(p_Var13 + 0x14)) = 0x17;
          *(undefined4 *)((int)pp_Var8 + (int)(p_Var13 + 0x18)) = uVar6;
          local_14 = (Node *)((int)pp_Var8 + (int)(p_Var13 + 8));
        }
      }
      else if (cVar1 == 'R') {
                    /* Unresolved local var: bool ParsedSeqId@[???] */
        in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
        local_14 = (Node *)0x0;
        NameInfo._0_4_ = parseName(in_stack_ffffff44,(NameState *)in_stack_ffffff48);
        if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
          pp_Var9 = in_ECX->_vptr_Node;
          pp_Var8 = *(_func_int ***)&in_ECX->K;
          bVar18 = true;
          if (pp_Var8 != pp_Var9) {
            bVar2 = *(byte *)pp_Var9;
            if (((char)bVar2 < '0') || (0x19 < (byte)(bVar2 + 0xbf) && 0x39 < bVar2)) {
              bVar18 = true;
            }
            else {
              do {
                bVar2 = *(byte *)pp_Var9;
                if (((char)bVar2 < '0') || (0x19 < (byte)(bVar2 + 0xbf) && 0x39 < bVar2)) break;
                pp_Var9 = (_func_int **)((int)pp_Var9 + 1);
                in_ECX->_vptr_Node = pp_Var9;
              } while (pp_Var9 != pp_Var8);
              bVar18 = false;
            }
          }
          if ((pp_Var9 == pp_Var8) || (*(byte *)pp_Var9 != 0x5f)) {
            if (!bVar18) goto LAB_0001d499;
          }
          else {
            in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 1);
          }
          local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[25],_(anonymous_namespace)::itanium_demangle::Node_*&>
                               (in_stack_ffffff44,(char (*) [25])in_stack_ffffff48,in_stack_ffffff4c
                               );
        }
      }
      else {
        local_14 = (Node *)0x0;
        if (cVar1 == 'V') {
                    /* Unresolved local var: Node * Name@[???] */
          in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
                    /* try { // try from 0001cdc7 to 0001ceef has its CatchHandler @ 0001d4f5 */
          local_14 = (Node *)0x0;
          pNVar10 = parseName(in_stack_ffffff44,(NameState *)in_stack_ffffff48);
          if (pNVar10 != (Node *)0x0) {
            pp_Var9 = in_ECX[0x233]._vptr_Node;
            p_Var13 = pp_Var9[1];
            pp_Var8 = pp_Var9;
            if (p_Var13 + -0xfd8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
              in_stack_ffffff44 =
                   (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)0x1000;
              pp_Var8 = malloc(0x1000);
              if (pp_Var8 == (_func_int **)0x0) goto LAB_0001d4dc;
              *pp_Var8 = (_func_int *)pp_Var9;
              pp_Var8[1] = (_func_int *)0x0;
              in_ECX[0x233]._vptr_Node = pp_Var8;
              p_Var13 = (_func_int *)0x0;
            }
            pp_Var8[1] = p_Var13 + 0x20;
            *(code *)((int)pp_Var8 + (int)(p_Var13 + 0xc)) = (code)0x15;
            *(ushort *)((int)pp_Var8 + (int)(p_Var13 + 0xd)) =
                 *(ushort *)((int)pp_Var8 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
            *(undefined ***)((int)pp_Var8 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c7b4;
            *(char **)((int)pp_Var8 + (int)(p_Var13 + 0x10)) = "guard variable for ";
            *(undefined4 *)((int)pp_Var8 + (int)(p_Var13 + 0x14)) = 0x13;
            *(Node **)((int)pp_Var8 + (int)(p_Var13 + 0x18)) = pNVar10;
            local_14 = (Node *)((int)pp_Var8 + (int)(p_Var13 + 8));
          }
        }
      }
    }
    goto LAB_0001d499;
  }
  if (*(char *)pp_Var9 != 'T') goto LAB_0001cc19;
  if ((uint)((int)pp_Var8 - (int)pp_Var9) < 2) {
switchD_0001cbef_caseD_42:
                    /* Unresolved local var: bool IsVirt@[???] */
    pp_Var9 = (_func_int **)((int)pp_Var9 + 1);
    in_ECX->_vptr_Node = pp_Var9;
    local_14 = (Node *)0x0;
    if (pp_Var8 == pp_Var9) {
      bVar18 = false;
    }
    else {
      bVar18 = *(char *)pp_Var9 == 'v';
    }
    bVar7 = parseCallOffset(in_stack_ffffff44);
    if (bVar7) goto LAB_0001d499;
    NameInfo._0_4_ = parseEncoding(in_stack_ffffff44,SUB41(in_stack_ffffff48,0));
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      if (bVar18) {
        local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[18],_(anonymous_namespace)::itanium_demangle::Node_*&>
                             (in_stack_ffffff44,(char (*) [18])in_stack_ffffff48,in_stack_ffffff4c);
      }
      else {
        local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[22],_(anonymous_namespace)::itanium_demangle::Node_*&>
                             (in_stack_ffffff44,(char (*) [22])in_stack_ffffff48,in_stack_ffffff4c);
      }
      goto LAB_0001d499;
    }
    goto LAB_0001d3b9;
  }
  switch(*(char *)((int)pp_Var9 + 1)) {
  case 'A':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
                    /* try { // try from 0001cbf6 to 0001cbfc has its CatchHandler @ 0001d4f5 */
    NameInfo._0_4_ = parseTemplateArg(in_stack_ffffff44);
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[31],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(char (*) [31])in_stack_ffffff48,in_stack_ffffff4c);
      goto LAB_0001d499;
    }
    break;
  default:
    goto switchD_0001cbef_caseD_42;
  case 'C':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
    FirstType = parseType(in_stack_ffffff44);
    local_14 = (Node *)0x0;
    if (FirstType == (Node *)0x0) goto LAB_0001d499;
    in_stack_ffffff44 =
         (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *)0x1;
    parseNumber((string_view *)0x1,
                (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 *)in_stack_ffffff48,SUB41(in_stack_ffffff4c,0));
    if (((NameInfo.CVQualifiers == QualNone) ||
        (pp_Var9 = in_ECX->_vptr_Node, pp_Var9 == *(_func_int ***)&in_ECX->K)) ||
       (*(char *)pp_Var9 != '_')) goto LAB_0001d499;
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 1);
    NameInfo._0_4_ = parseType(in_stack_ffffff44);
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      in_stack_ffffff44 =
           (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)&FirstType;
      local_14 = make<(anonymous_namespace)::itanium_demangle::CtorVtableSpecialName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(Node **)in_stack_ffffff48,in_stack_ffffff4c);
      goto LAB_0001d499;
    }
    break;
  case 'H':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
                    /* try { // try from 0001d20d to 0001d3a0 has its CatchHandler @ 0001d4f5 */
    local_14 = (Node *)0x0;
    NameInfo._0_4_ = parseName(in_stack_ffffff44,(NameState *)in_stack_ffffff48);
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[41],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(char (*) [41])in_stack_ffffff48,in_stack_ffffff4c);
    }
    goto LAB_0001d499;
  case 'I':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
    NameInfo._0_4_ = parseType(in_stack_ffffff44);
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[14],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(char (*) [14])in_stack_ffffff48,in_stack_ffffff4c);
      goto LAB_0001d499;
    }
    break;
  case 'S':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
    NameInfo._0_4_ = parseType(in_stack_ffffff44);
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[19],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(char (*) [19])in_stack_ffffff48,in_stack_ffffff4c);
      goto LAB_0001d499;
    }
    break;
  case 'T':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
    NameInfo._0_4_ = parseType(in_stack_ffffff44);
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[9],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(char (*) [9])in_stack_ffffff48,in_stack_ffffff4c);
      goto LAB_0001d499;
    }
    break;
  case 'V':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
    NameInfo._0_4_ = parseType(in_stack_ffffff44);
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[12],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(char (*) [12])in_stack_ffffff48,in_stack_ffffff4c);
      goto LAB_0001d499;
    }
    break;
  case 'W':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
    local_14 = (Node *)0x0;
    NameInfo._0_4_ = parseName(in_stack_ffffff44,(NameState *)in_stack_ffffff48);
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      in_stack_ffffff44 =
           (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)&NameInfo;
      local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(char (*) [34])in_stack_ffffff48,in_stack_ffffff4c);
    }
    goto LAB_0001d499;
  case 'c':
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var9 + 2);
    bVar18 = parseCallOffset(in_stack_ffffff44);
    local_14 = (Node *)0x0;
    if ((bVar18) || (bVar18 = parseCallOffset(in_stack_ffffff44), bVar18)) goto LAB_0001d499;
    NameInfo._0_4_ = parseEncoding(in_stack_ffffff44,SUB41(in_stack_ffffff48,0));
    if ((Node *)NameInfo._0_4_ != (Node *)0x0) {
      local_14 = make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[27],_(anonymous_namespace)::itanium_demangle::Node_*&>
                           (in_stack_ffffff44,(char (*) [27])in_stack_ffffff48,in_stack_ffffff4c);
      goto LAB_0001d499;
    }
  }
LAB_0001d3b9:
  local_14 = (Node *)0x0;
LAB_0001d499:
  SaveTemplateParams::~SaveTemplateParams((SaveTemplateParams *)in_stack_ffffff44);
  return local_14;
LAB_0001d178:
  in_stack_ffffff44 = local_30;
  popTrailingNodeArray
            ((NodeArray *)local_30,
             (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)in_stack_ffffff48,(size_t)in_stack_ffffff4c);
  pp_Var8 = in_ECX->_vptr_Node;
  pp_Var9 = *(_func_int ***)&in_ECX->K;
LAB_0001d18d:
  Requires = (Node *)0x0;
  if ((pp_Var8 != pp_Var9) && (*(char *)pp_Var8 == 'Q')) {
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var8 + 1);
                    /* Unresolved local var: ScopedOverride<bool>
                       SaveIncompleteTemplateParameterTracking@[???] */
    uVar3 = in_ECX[0x30].field_0x6;
    in_ECX[0x30].field_0x6 = 1;
                    /* try { // try from 0001d1b1 to 0001d1b7 has its CatchHandler @ 0001d4e1 */
    Requires = parseExpr(in_stack_ffffff44);
    in_ECX[0x30].field_0x6 = uVar3;
    if (Requires == (Node *)0x0) goto LAB_0001d1fe;
  }
  in_stack_ffffff44 =
       (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        *)&Name;
  local_14 = make<(anonymous_namespace)::itanium_demangle::FunctionEncoding,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::NodeArray_&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Qualifiers_&,_(anonymous_namespace)::itanium_demangle::FunctionRefQual_&>
                       (in_stack_ffffff44,&FirstType,&Attrs,(NodeArray *)&Requires,
                        (Node **)&NameInfo.CVQualifiers,(Node **)&NameInfo.ReferenceQualifier,
                        in_stack_ffffff5c,(FunctionRefQual *)SaveTemplateParamsScope.Parser);
  goto LAB_0001d499;
}

