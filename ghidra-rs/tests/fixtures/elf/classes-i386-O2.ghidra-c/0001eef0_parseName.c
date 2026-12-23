
/* WARNING: Type propagation algorithm not settling */
/* DWARF original prototype: Node *
   parseName(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, NameState * State) */

Node * __thiscall
anon_unknown.dwarf_332d::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseName(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *this,NameState *State)

{
  undefined1 uVar1;
  uint uVar2;
  _func_int **pp_Var3;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *pAVar4;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *pAVar5;
  _func_int **pp_Var6;
  Node *in_ECX;
  _func_int *p_Var7;
  Node *in_EDX;
  _func_int **pp_Var8;
  int iVar9;
  size_t __n;
  Node *pNVar10;
  FunctionRefQual *pFVar11;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *in_stack_ffffff74;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *__src;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *in_stack_ffffff78;
  size_t __size;
  Node *in_stack_ffffff7c;
  ModuleName *in_stack_ffffff80;
  bool IsSubst;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *local_30;
  Node *N;
  Node *Encoding;
  Node *local_20;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *local_1c;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *local_18;
  Node *local_14;
  
                    /* Unresolved local var: Node * Result@[???] */
  pp_Var3 = in_ECX->_vptr_Node;
  pp_Var6 = *(_func_int ***)&in_ECX->K;
  local_20 = in_EDX;
  local_14 = in_ECX;
  if (pp_Var6 == pp_Var3) {
LAB_0001ef5c:
    _IsSubst = (Node *)((uint)_IsSubst & 0xffffff00);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)&IsSubst;
    pAVar5 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseUnscopedName(pAVar4,(NameState *)in_stack_ffffff78,(bool *)in_stack_ffffff7c);
    pNVar10 = local_14;
    uVar1 = SUB41(in_stack_ffffff78,0);
    if (pAVar5 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    if ((*(_func_int ***)&in_ECX->K == in_ECX->_vptr_Node) || (*(char *)in_ECX->_vptr_Node != 'I'))
    {
      if (IsSubst != false) {
        pAVar5 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  *)0x0;
      }
    }
    else {
      local_18 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  *)0x0;
                    /* Unresolved local var: Node * TA@[???] */
      if (IsSubst == false) {
        pp_Var3 = local_14[0x13]._vptr_Node;
        if (pp_Var3 == *(_func_int ***)&local_14[0x13].K) {
          __src = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    **)&local_14[0x12].K;
          __n = (int)pp_Var3 - (int)__src;
                    /* Unresolved local var: size_t S@[???] */
          __size = __n * 2;
          local_1c = pAVar5;
          if (__src == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                        *)(local_14 + 0x14)) {
                    /* Unresolved local var: Node * * Tmp@[???] */
            pAVar5 = malloc(__size);
            if (pAVar5 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                           *)0x0) goto LAB_0001f5c9;
            pAVar4 = pAVar5;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __result@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg6(ESI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg6(ESI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
            memmove(pAVar5,__src,__n);
            uVar1 = SUB41(__src,0);
            *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              **)&local_14[0x12].K = pAVar5;
            pNVar10 = local_14;
          }
          else {
            pAVar5 = realloc(__src,__size);
            uVar1 = (undefined1)__size;
            *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              **)&pNVar10[0x12].K = pAVar5;
            pAVar4 = __src;
            if (pAVar5 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                           *)0x0) {
LAB_0001f5c9:
                    /* WARNING: Subroutine does not return */
              abort();
            }
          }
          pp_Var3 = (_func_int **)((int)pAVar5 + __n);
          *(Node ***)&pNVar10[0x13].K = (pAVar5->Names).Inline + ((int)__n >> 1) + -5;
          pAVar5 = local_1c;
        }
        pNVar10[0x13]._vptr_Node = pp_Var3 + 1;
        *pp_Var3 = (_func_int *)pAVar5;
        in_EDX = local_20;
      }
      local_1c = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  *)parseTemplateArgs(pAVar4,(bool)uVar1);
      if (local_1c ==
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *)0x0) {
        return (Node *)local_18;
      }
      if (in_EDX != (Node *)0x0) {
        *(undefined1 *)((int)&in_EDX->_vptr_Node + 1) = 1;
      }
      pp_Var3 = local_14[0x233]._vptr_Node;
      p_Var7 = pp_Var3[1];
      pp_Var6 = pp_Var3;
      if (p_Var7 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pp_Var6 = malloc(0x1000);
        if (pp_Var6 == (_func_int **)0x0) {
LAB_0001f5ce:
                    /* WARNING: Subroutine does not return */
          std::terminate();
        }
        *pp_Var6 = (_func_int *)pp_Var3;
        pp_Var6[1] = (_func_int *)0x0;
        local_14[0x233]._vptr_Node = pp_Var6;
        p_Var7 = (_func_int *)0x0;
      }
      pp_Var6[1] = p_Var7 + 0x10;
      *(undefined1 *)((int)pp_Var6 + (int)(p_Var7 + 0xc)) = 0x2d;
      *(ushort *)((int)pp_Var6 + (int)(p_Var7 + 0xd)) =
           *(ushort *)((int)pp_Var6 + (int)(p_Var7 + 0xd)) & 0xf000 | 0x540;
      *(undefined ***)((int)pp_Var6 + (int)(p_Var7 + 8)) = &PTR_hasRHSComponentSlow_0003d8b4;
      *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        **)((int)pp_Var6 + (int)(p_Var7 + 0x10)) = pAVar5;
      *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        **)((int)pp_Var6 + (int)(p_Var7 + 0x14)) = local_1c;
      pAVar5 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)((int)pp_Var6 + (int)(p_Var7 + 8));
    }
    return (Node *)pAVar5;
  }
  if (*(char *)pp_Var3 == 'Z') {
                    /* Unresolved local var: Node * Entity@[???] */
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var3 + 1);
    Encoding = parseEncoding(in_stack_ffffff74,SUB41(in_stack_ffffff78,0));
    local_18 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)0x0;
    if (Encoding == (Node *)0x0) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    pp_Var3 = in_ECX->_vptr_Node;
    if (pp_Var3 == *(_func_int ***)&in_ECX->K) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    if (*(char *)pp_Var3 != 'E') {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    pp_Var6 = (_func_int **)((int)pp_Var3 + 1);
    in_ECX->_vptr_Node = pp_Var6;
    if ((pp_Var6 != *(_func_int ***)&in_ECX->K) && (*(char *)pp_Var6 == 's')) {
      in_ECX->_vptr_Node = (_func_int **)((int)pp_Var3 + 2);
      pp_Var3 = (_func_int **)
                parse_discriminator((itanium_demangle *)in_stack_ffffff74,(char *)in_stack_ffffff78,
                                    (char *)in_stack_ffffff7c);
      in_ECX->_vptr_Node = pp_Var3;
      _IsSubst = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                           (in_stack_ffffff74,(char (*) [15])in_stack_ffffff78);
      pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)make<(anonymous_namespace)::itanium_demangle::LocalName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                            ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)&IsSubst,(Node **)in_stack_ffffff78,(Node **)in_stack_ffffff7c);
      return (Node *)pAVar4;
    }
    SaveTemplateParams::SaveTemplateParams
              ((SaveTemplateParams *)in_stack_ffffff74,in_stack_ffffff78);
    pp_Var3 = in_ECX->_vptr_Node;
    if ((pp_Var3 == *(_func_int ***)&in_ECX->K) || (*(char *)pp_Var3 != 'd')) {
                    /* try { // try from 0001f48d to 0001f495 has its CatchHandler @ 0001f5d5 */
      N = parseName(in_stack_ffffff74,(NameState *)in_stack_ffffff78);
      if (N != (Node *)0x0) {
        pp_Var3 = (_func_int **)
                  parse_discriminator((itanium_demangle *)in_stack_ffffff74,
                                      (char *)in_stack_ffffff78,(char *)in_stack_ffffff7c);
        in_ECX->_vptr_Node = pp_Var3;
LAB_0001f4a9:
        in_stack_ffffff74 =
             (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)&N;
        pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  *)make<(anonymous_namespace)::itanium_demangle::LocalName,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                              (in_stack_ffffff74,(Node **)in_stack_ffffff78,
                               (Node **)in_stack_ffffff7c);
        goto LAB_0001f4bd;
      }
    }
    else {
      in_ECX->_vptr_Node = (_func_int **)((int)pp_Var3 + 1);
      in_stack_ffffff74 =
           (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)0x1;
      parseNumber((string_view *)0x1,in_stack_ffffff78,SUB41(in_stack_ffffff7c,0));
      pp_Var3 = in_ECX->_vptr_Node;
      pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)0x0;
      if ((pp_Var3 == *(_func_int ***)&in_ECX->K) || (*(char *)pp_Var3 != '_')) goto LAB_0001f4bd;
      in_ECX->_vptr_Node = (_func_int **)((int)pp_Var3 + 1);
                    /* try { // try from 0001f47b to 0001f483 has its CatchHandler @ 0001f5d3 */
      N = parseName(in_stack_ffffff74,(NameState *)in_stack_ffffff78);
      if (N != (Node *)0x0) goto LAB_0001f4a9;
    }
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)0x0;
LAB_0001f4bd:
    local_18 = pAVar4;
    SaveTemplateParams::~SaveTemplateParams((SaveTemplateParams *)in_stack_ffffff74);
    return (Node *)local_18;
  }
  if (*(char *)pp_Var3 != 'N') goto LAB_0001ef5c;
                    /* Unresolved local var: Node * SoFar@[???] */
  pp_Var8 = (_func_int **)((int)pp_Var3 + 1);
  in_ECX->_vptr_Node = pp_Var8;
  uVar2 = 0;
  if (pp_Var8 == pp_Var6) {
LAB_0001f082:
    if ((pp_Var8 != pp_Var6) && (*(char *)pp_Var8 == 'V')) {
      pp_Var8 = (_func_int **)((int)pp_Var8 + 1);
      in_ECX->_vptr_Node = pp_Var8;
      uVar2 = uVar2 | 2;
    }
    if ((pp_Var8 != pp_Var6) && (*(char *)pp_Var8 == 'K')) {
      pp_Var8 = (_func_int **)((int)pp_Var8 + 1);
      in_ECX->_vptr_Node = pp_Var8;
      uVar2 = uVar2 | 1;
    }
    if (in_EDX != (Node *)0x0) {
      *(uint *)&in_EDX->K = uVar2;
    }
    if (pp_Var8 == pp_Var6) {
LAB_0001f0e0:
      if (in_EDX == (Node *)0x0) goto LAB_0001f0f1;
      iVar9 = 8;
      uVar1 = 0;
    }
    else if (*(char *)pp_Var8 == 'O') {
      pp_Var8 = (_func_int **)((int)pp_Var8 + 1);
      in_ECX->_vptr_Node = pp_Var8;
      if (in_EDX == (Node *)0x0) goto LAB_0001f0f1;
      uVar1 = 2;
      iVar9 = 8;
    }
    else {
      if (*(char *)pp_Var8 != 'R') goto LAB_0001f0e0;
      pp_Var8 = (_func_int **)((int)pp_Var8 + 1);
      in_ECX->_vptr_Node = pp_Var8;
      if (in_EDX == (Node *)0x0) goto LAB_0001f0f1;
      uVar1 = 1;
      iVar9 = 8;
    }
  }
  else {
    if (*(char *)pp_Var8 != 'H') {
                    /* Unresolved local var: Qualifiers CVTmp@[???]
                       Unresolved local var: Qualifiers CVR@[???] */
      if (*(char *)pp_Var8 == 'r') {
        pp_Var8 = (_func_int **)((int)pp_Var3 + 2);
        in_ECX->_vptr_Node = pp_Var8;
        uVar2 = 4;
      }
      goto LAB_0001f082;
    }
    pp_Var8 = (_func_int **)((int)pp_Var3 + 2);
    in_ECX->_vptr_Node = pp_Var8;
    if (in_EDX == (Node *)0x0) goto LAB_0001f0f1;
    uVar1 = 1;
    iVar9 = 0x10;
  }
  *(undefined1 *)((int)&in_EDX->_vptr_Node + iVar9) = uVar1;
LAB_0001f0f1:
  local_30 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)(in_ECX + 0x14);
  local_1c = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)0x0;
LAB_0001f110:
  pNVar10 = local_14;
  if ((pp_Var8 != pp_Var6) && (*(char *)pp_Var8 == 'E')) {
    in_ECX->_vptr_Node = (_func_int **)((int)pp_Var8 + 1);
    if (local_1c ==
        (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         *)0x0) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    if (*(_func_int ***)&in_ECX[0x12].K == in_ECX[0x13]._vptr_Node) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    in_ECX[0x13]._vptr_Node = in_ECX[0x13]._vptr_Node + -1;
    return (Node *)local_1c;
  }
  if (in_EDX != (Node *)0x0) {
    *(undefined1 *)((int)&in_EDX->_vptr_Node + 1) = 0;
  }
  pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)0x0;
  if (pp_Var6 == pp_Var8) {
switchD_0001f630_caseD_2a:
    pNVar10 = local_14;
    pAVar5 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseUnqualifiedName
                          (local_1c,(NameState *)pAVar4,in_stack_ffffff7c,in_stack_ffffff80);
    in_stack_ffffff74 = local_1c;
    in_stack_ffffff78 = pAVar4;
    goto LAB_0001f326;
  }
  switch(*(char *)pp_Var8) {
  case 'D':
    if (((uint)((int)pp_Var6 - (int)pp_Var8) < 2) || ((*(byte *)((int)pp_Var8 + 1) | 0x20) != 0x74))
    goto switchD_0001f630_caseD_2a;
    if (local_1c !=
        (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         *)0x0) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    pAVar5 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseDecltype(in_stack_ffffff74);
    break;
  default:
    goto switchD_0001f630_caseD_2a;
  case 'I':
    local_18 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)0x0;
                    /* Unresolved local var: Node * TA@[???] */
    if (local_1c ==
        (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         *)0x0) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseTemplateArgs(in_stack_ffffff74,SUB41(in_stack_ffffff78,0));
    if (pAVar4 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) {
      return (Node *)local_18;
    }
    if (*(Kind *)&local_1c->Last == KNameWithTemplateArgs) {
      return (Node *)local_18;
    }
    if (in_EDX != (Node *)0x0) {
      *(undefined1 *)((int)&in_EDX->_vptr_Node + 1) = 1;
    }
    pp_Var3 = pNVar10[0x233]._vptr_Node;
    p_Var7 = pp_Var3[1];
    pp_Var6 = pp_Var3;
    local_18 = pAVar4;
    if (p_Var7 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      in_stack_ffffff74 =
           (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)0x1000;
      pp_Var6 = malloc(0x1000);
      if (pp_Var6 == (_func_int **)0x0) goto LAB_0001f5ce;
      *pp_Var6 = (_func_int *)pp_Var3;
      pp_Var6[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var6;
      p_Var7 = (_func_int *)0x0;
    }
    pp_Var6[1] = p_Var7 + 0x10;
    *(undefined1 *)((int)pp_Var6 + (int)(p_Var7 + 0xc)) = 0x2d;
    *(ushort *)((int)pp_Var6 + (int)(p_Var7 + 0xd)) =
         *(ushort *)((int)pp_Var6 + (int)(p_Var7 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var6 + (int)(p_Var7 + 8)) = &PTR_hasRHSComponentSlow_0003d8b4;
    *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      **)((int)pp_Var6 + (int)(p_Var7 + 0x10)) = local_1c;
    *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      **)((int)pp_Var6 + (int)(p_Var7 + 0x14)) = local_18;
    pAVar5 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)((int)pp_Var6 + (int)(p_Var7 + 8));
    in_ECX = local_14;
    goto LAB_0001f32e;
  case 'S':
                    /* Unresolved local var: ModuleName * Module@[???]
                       Unresolved local var: Node * S@[???] */
    if ((1 < (uint)((int)pp_Var6 - (int)pp_Var8)) && (*(char *)((int)pp_Var8 + 1) == 't')) {
      local_14->_vptr_Node = (_func_int **)((int)pp_Var8 + 2);
      pp_Var3 = local_14[0x233]._vptr_Node;
      p_Var7 = pp_Var3[1];
      pp_Var6 = pp_Var3;
      if (p_Var7 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
        in_stack_ffffff74 =
             (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)0x1000;
        pp_Var6 = malloc(0x1000);
        if (pp_Var6 == (_func_int **)0x0) goto LAB_0001f5ce;
        *pp_Var6 = (_func_int *)pp_Var3;
        pp_Var6[1] = (_func_int *)0x0;
        local_14[0x233]._vptr_Node = pp_Var6;
        p_Var7 = (_func_int *)0x0;
      }
      pp_Var6[1] = p_Var7 + 0x10;
      pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)((int)pp_Var6 + (int)(p_Var7 + 8));
      *(undefined1 *)((int)pp_Var6 + (int)(p_Var7 + 0xc)) = 8;
      *(ushort *)((int)pp_Var6 + (int)(p_Var7 + 0xd)) =
           *(ushort *)((int)pp_Var6 + (int)(p_Var7 + 0xd)) & 0xf000 | 0x540;
      *(undefined ***)((int)pp_Var6 + (int)(p_Var7 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
      *(char **)((int)pp_Var6 + (int)(p_Var7 + 0x10)) = "std";
      *(undefined4 *)((int)pp_Var6 + (int)(p_Var7 + 0x14)) = 3;
      goto LAB_0001f3e6;
    }
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseSubstitution(in_stack_ffffff74);
    if (pAVar4 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    if (*(Kind *)&pAVar4->Last == KModuleName) goto switchD_0001f630_caseD_2a;
LAB_0001f3e6:
    if (local_1c !=
        (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         *)0x0) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    pp_Var8 = local_14->_vptr_Node;
    pp_Var6 = *(_func_int ***)&local_14->K;
    in_ECX = local_14;
    local_1c = pAVar4;
    goto LAB_0001f110;
  case 'T':
    if (local_1c !=
        (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         *)0x0) {
      return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                      *)0x0;
    }
    pAVar5 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseTemplateParam(in_stack_ffffff74);
  }
LAB_0001f326:
  in_ECX = pNVar10;
  if (pAVar5 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 *)0x0) {
    return (Node *)(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)0x0;
  }
LAB_0001f32e:
  pFVar11 = (FunctionRefQual *)in_ECX[0x13]._vptr_Node;
  local_1c = pAVar5;
  if (pFVar11 == (FunctionRefQual *)*(int **)&in_ECX[0x13].K) {
    in_stack_ffffff74 =
         *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           **)&in_ECX[0x12].K;
    pNVar10 = (Node *)(pFVar11 + -(int)in_stack_ffffff74);
                    /* Unresolved local var: size_t S@[???] */
    in_stack_ffffff78 =
         (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *)((int)pNVar10 * 2);
    if (in_stack_ffffff74 == local_30) {
      local_18 = in_stack_ffffff74;
                    /* Unresolved local var: Node * * Tmp@[???] */
      pAVar4 = malloc((size_t)in_stack_ffffff78);
      if (pAVar4 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                     *)0x0) goto LAB_0001f5c9;
      in_stack_ffffff74 = pAVar4;
      in_stack_ffffff78 = local_18;
      in_stack_ffffff7c = pNVar10;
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
      memmove(pAVar4,local_18,(size_t)pNVar10);
      *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        **)&local_14[0x12].K = pAVar4;
      in_ECX = local_14;
    }
    else {
      pAVar4 = realloc(in_stack_ffffff74,(size_t)in_stack_ffffff78);
      *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        **)&in_ECX[0x12].K = pAVar4;
      if (pAVar4 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                     *)0x0) goto LAB_0001f5c9;
    }
    pFVar11 = (FunctionRefQual *)((int)&pNVar10[-1]._vptr_Node + (int)&pAVar4->Names);
    *(Node ***)&in_ECX[0x13].K = (pAVar4->Names).Inline + ((int)pNVar10 >> 1) + -5;
  }
  in_ECX[0x13]._vptr_Node = (_func_int **)(pFVar11 + 4);
  *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
    **)pFVar11 = local_1c;
  pp_Var8 = in_ECX->_vptr_Node;
  pp_Var3 = *(_func_int ***)&in_ECX->K;
  pp_Var6 = pp_Var8;
  in_EDX = local_20;
  if ((pp_Var8 != pp_Var3) && (pp_Var6 = pp_Var3, *(char *)pp_Var8 == 'M')) {
    pp_Var8 = (_func_int **)((int)pp_Var8 + 1);
    in_ECX->_vptr_Node = pp_Var8;
  }
  goto LAB_0001f110;
}

