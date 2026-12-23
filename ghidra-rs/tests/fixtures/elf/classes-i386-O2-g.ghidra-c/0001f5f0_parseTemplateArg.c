
/* WARNING: Removing unreachable block (ram,0x0001e727) */
/* WARNING: Removing unreachable block (ram,0x0001e734) */
/* WARNING: Type propagation algorithm not settling */
/* DWARF original prototype: Node *
   parseTemplateArg(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

Node * __thiscall
anon_unknown.dwarf_cf16::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseTemplateArg(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *this)

{
  int iVar1;
  uint uVar2;
  void *pvVar3;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *pAVar4;
  _func_int **pp_Var5;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *pAVar6;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *__dest;
  char *pcVar7;
  Node *pNVar8;
  int *piVar9;
  Node *pNVar10;
  int *piVar11;
  _func_int **pp_Var12;
  int *piVar13;
  _func_int *p_Var14;
  int *in_ECX;
  TemplateParamList *Params;
  _func_int **pp_Var15;
  int iVar16;
  Node *pNVar17;
  undefined4 *puVar18;
  size_t sVar19;
  uint uVar20;
  size_t sVar21;
  basic_string_view<char,_std::__1::char_traits<char>_> *pbVar22;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *in_stack_ffffffc4;
  char *this_00;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *in_stack_ffffffc8;
  basic_string_view<char,_std::__1::char_traits<char>_> *in_stack_ffffffcc;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *in_stack_ffffffd0;
  Node *pNStack_2c;
  Node *pNStack_28;
  NodeArray Args;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *local_1c;
  Node **local_18;
  Node *local_14;
  
  pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)*in_ECX;
  piVar13 = (int *)in_ECX[1];
  pp_Var15 = (_func_int **)((int)piVar13 - (int)pAVar4);
  if (pp_Var15 == (_func_int **)0x0) goto switchD_0001f630_caseD_4e;
  uVar20 = (int)*(char *)&pAVar4->First - 0x4a;
  uVar2 = uVar20 >> 1;
  if (7 < (uVar2 | (uint)((uVar20 & 1) != 0) << 0x1f)) goto switchD_0001f630_caseD_4e;
  sVar21 = (int)&__DT_PLTGOT + (&UINT_00011f2c)[uVar2];
  switch(*(char *)&pAVar4->First) {
  case '\0':
  case '\x01':
    goto LAB_0001ec43;
  case '\f':
  case '\r':
    goto LAB_0001ec59;
  case '\x0e':
  case '\x0f':
    goto LAB_0001ec1d;
  case '\x10':
  case '\x11':
    goto LAB_0001eb15;
  case '\x12':
  case '\x13':
    goto LAB_0001ec30;
  case '\x16':
  case '\x17':
    goto LAB_0001ec0a;
  case '\x18':
  case '\x19':
    goto LAB_0001ec43;
  case '$':
  case '%':
LAB_0001ec59:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[13]>
                          (in_stack_ffffffc4,(char (*) [13])in_stack_ffffffc8);
    break;
  case '&':
  case '\'':
LAB_0001ec1d:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[22]>
                          (in_stack_ffffffc4,(char (*) [22])in_stack_ffffffc8);
    break;
  case '(':
  case ')':
switchD_0001f147_caseD_44:
    if (piVar13 < (int *)0x2) goto switchD_0001f147_caseD_45;
    if ((*(byte *)((int)pp_Var15 + 1) | 0x20) != 0x74) goto switchD_0001f147_caseD_45;
    if (local_1c !=
        (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         *)0x0) {
      return (Node *)0x0;
    }
    pAVar6 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseDecltype(in_stack_ffffffc4);
LAB_0001f326:
    if (pAVar6 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) {
      return (Node *)0x0;
    }
LAB_0001f32e:
    pp_Var15 = local_14[0x13]._vptr_Node;
    if (pp_Var15 == *(_func_int ***)&local_14[0x13].K) {
      in_stack_ffffffc8 =
           *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             **)&local_14[0x12].K;
      pbVar22 = (basic_string_view<char,_std::__1::char_traits<char>_> *)
                ((int)pp_Var15 - (int)in_stack_ffffffc8);
      pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)((int)pbVar22 * 2);
      if (in_stack_ffffffc8 == in_stack_ffffffd0) {
        __dest = malloc((size_t)pAVar4);
        if (__dest == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                       *)0x0) goto LAB_0001f5c9;
        in_stack_ffffffc4 = __dest;
        in_stack_ffffffcc = pbVar22;
        memmove(__dest,in_stack_ffffffc8,(size_t)pbVar22);
        *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          **)&local_14[0x12].K = __dest;
      }
      else {
        __dest = realloc(in_stack_ffffffc8,(size_t)pAVar4);
        *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          **)&local_14[0x12].K = __dest;
        in_stack_ffffffc4 = in_stack_ffffffc8;
        in_stack_ffffffc8 = pAVar4;
        if (__dest == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                       *)0x0) {
LAB_0001f5c9:
                    /* WARNING: Subroutine does not return */
          abort();
        }
      }
      pp_Var15 = (_func_int **)((int)__dest + (int)pbVar22);
      *(Node ***)&local_14[0x13].K = (__dest->Names).Inline + ((int)pbVar22 >> 1) + -5;
    }
    local_14[0x13]._vptr_Node = pp_Var15 + 1;
    *pp_Var15 = (_func_int *)pAVar6;
    pp_Var15 = local_14->_vptr_Node;
    pp_Var5 = *(_func_int ***)&local_14->K;
    pp_Var12 = pp_Var15;
    sVar21 = Args.NumElements;
    local_1c = pAVar6;
    if ((pp_Var15 != pp_Var5) && (pp_Var12 = pp_Var5, *(char *)pp_Var15 == 'M')) {
      pp_Var15 = (_func_int **)((int)pp_Var15 + 1);
      local_14->_vptr_Node = pp_Var15;
    }
    do {
      if ((pp_Var15 != pp_Var12) && (*(char *)pp_Var15 == 'E')) {
        local_14->_vptr_Node = (_func_int **)((int)pp_Var15 + 1);
        if (local_1c ==
            (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             *)0x0) {
          return (Node *)0x0;
        }
        if (*(_func_int ***)&local_14[0x12].K == local_14[0x13]._vptr_Node) {
          return (Node *)0x0;
        }
        local_14[0x13]._vptr_Node = local_14[0x13]._vptr_Node + -1;
        return (Node *)local_1c;
      }
      if (sVar21 != 0) {
        *(undefined1 *)(sVar21 + 1) = 0;
      }
      pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)0x0;
      piVar13 = (int *)((int)pp_Var12 - (int)pp_Var15);
      if (piVar13 == (int *)0x0) goto switchD_0001f147_caseD_45;
      switch(*(char *)pp_Var15) {
      case 'D':
        goto switchD_0001f147_caseD_44;
      default:
        goto switchD_0001f147_caseD_45;
      case 'I':
        goto switchD_0001f147_caseD_49;
      case 'S':
switchD_0001f147_caseD_53:
        if ((piVar13 < (int *)0x2) || (*(char *)((int)pp_Var15 + 1) != 't')) {
          pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)parseSubstitution(in_stack_ffffffc4);
          if (pAVar4 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                         *)0x0) {
            return (Node *)0x0;
          }
          if (*(Kind *)&pAVar4->Last == KModuleName) goto switchD_0001f147_caseD_45;
        }
        else {
          local_14->_vptr_Node = (_func_int **)((int)pp_Var15 + 2);
          pp_Var15 = local_14[0x233]._vptr_Node;
          p_Var14 = pp_Var15[1];
          pp_Var5 = pp_Var15;
          if (p_Var14 + -0xfe8 < (code *)0xfffff008) {
            in_stack_ffffffc4 =
                 (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  *)0x1000;
            pp_Var5 = malloc(0x1000);
            if (pp_Var5 == (_func_int **)0x0) goto LAB_0001f5ce;
            *pp_Var5 = (_func_int *)pp_Var15;
            pp_Var5[1] = (_func_int *)0x0;
            local_14[0x233]._vptr_Node = pp_Var5;
            p_Var14 = (_func_int *)0x0;
          }
          pp_Var5[1] = p_Var14 + 0x10;
          pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    *)((int)pp_Var5 + (int)(p_Var14 + 8));
          *(code *)((int)pp_Var5 + (int)(p_Var14 + 0xc)) = (code)0x8;
          *(ushort *)((int)pp_Var5 + (int)(p_Var14 + 0xd)) =
               *(ushort *)((int)pp_Var5 + (int)(p_Var14 + 0xd)) & 0xf000 | 0x540;
          *(undefined ***)((int)pp_Var5 + (int)(p_Var14 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
          *(char **)((int)pp_Var5 + (int)(p_Var14 + 0x10)) = "std";
          *(undefined4 *)((int)pp_Var5 + (int)(p_Var14 + 0x14)) = 3;
        }
        if (local_1c !=
            (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             *)0x0) {
          return (Node *)0x0;
        }
        pp_Var15 = local_14->_vptr_Node;
        pp_Var12 = *(_func_int ***)&local_14->K;
        local_1c = pAVar4;
        break;
      case 'T':
        goto switchD_0001f147_caseD_54;
      }
    } while( true );
  case '*':
  case '+':
  case ',':
  case '-':
  case '.':
  case '/':
  case '0':
  case '1':
  case '4':
  case '5':
  case '6':
  case '7':
  case '8':
  case '9':
  case ':':
  case ';':
  case '<':
  case '=':
  case '>':
  case '?':
  case '@':
  case 'A':
  case 'B':
  case 'C':
  case 'D':
  case 'E':
    goto switchD_0001f147_caseD_45;
  case '2':
  case '3':
    goto switchD_0001f147_caseD_49;
  case 'F':
  case 'G':
    goto switchD_0001f147_caseD_53;
  case 'H':
  case 'I':
    goto switchD_0001f147_caseD_54;
  case 'J':
  case 'K':
                    /* Unresolved local var: size_t ArgsBegin@[???] */
    piVar9 = (int *)((int)&pAVar4->First + 1);
    *in_ECX = (int)piVar9;
    iVar16 = in_ECX[3];
    iVar1 = in_ECX[2];
    while ((piVar9 == piVar13 || ((char)*piVar9 != 'E'))) {
      pNVar10 = parseTemplateArg(in_stack_ffffffc4);
      if (pNVar10 == (Node *)0x0) {
        return (Node *)0x0;
      }
      puVar18 = (undefined4 *)in_ECX[3];
      if (puVar18 == (undefined4 *)in_ECX[4]) {
        in_stack_ffffffc4 =
             (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)in_ECX[2];
        pbVar22 = (basic_string_view<char,_std::__1::char_traits<char>_> *)
                  ((int)puVar18 - (int)in_stack_ffffffc4);
        in_stack_ffffffc8 =
             (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)((int)pbVar22 * 2);
        if (in_stack_ffffffc4 ==
            (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             *)(in_ECX + 5)) {
                    /* Unresolved local var: Node * * Tmp@[???] */
          pAVar4 = malloc((size_t)in_stack_ffffffc8);
          if (pAVar4 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                         *)0x0) {
LAB_0001f8da:
                    /* WARNING: Subroutine does not return */
            abort();
          }
          pAVar6 = pAVar4;
          in_stack_ffffffc8 = in_stack_ffffffc4;
          in_stack_ffffffcc = pbVar22;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg7(EDI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg7(EDI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
          memmove(pAVar4,in_stack_ffffffc4,(size_t)pbVar22);
          in_ECX[2] = (int)pAVar4;
          in_stack_ffffffc4 = pAVar6;
        }
        else {
          pAVar4 = realloc(in_stack_ffffffc4,(size_t)in_stack_ffffffc8);
          in_ECX[2] = (int)pAVar4;
          if (pAVar4 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                         *)0x0) goto LAB_0001f8da;
        }
        puVar18 = (undefined4 *)((int)pAVar4 + (int)pbVar22);
        in_ECX[4] = (int)((pAVar4->Names).Inline + ((int)pbVar22 >> 1) + -5);
      }
      in_ECX[3] = (int)(puVar18 + 1);
      *puVar18 = pNVar10;
      piVar13 = (int *)in_ECX[1];
      piVar9 = (int *)*in_ECX;
    }
    *in_ECX = (int)((int)piVar9 + 1);
    popTrailingNodeArray
              ((NodeArray *)(iVar16 - iVar1 >> 2),in_stack_ffffffc8,(size_t)in_stack_ffffffcc);
    piVar13 = (int *)in_ECX[0x466];
    iVar16 = piVar13[1];
    piVar9 = piVar13;
    if (iVar16 - 0xfe8U < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      piVar9 = malloc(0x1000);
      if (piVar9 == (int *)0x0) {
LAB_0001f8df:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *piVar9 = (int)piVar13;
      piVar9[1] = 0;
      in_ECX[0x466] = (int)piVar9;
      iVar16 = 0;
    }
    piVar9[1] = iVar16 + 0x10;
    *(undefined1 *)((int)piVar9 + iVar16 + 0xc) = 0x29;
    *(ushort *)((int)piVar9 + iVar16 + 0xd) =
         *(ushort *)((int)piVar9 + iVar16 + 0xd) & 0xf000 | 0x540;
    *(undefined ***)((int)piVar9 + iVar16 + 8) = &PTR_hasRHSComponentSlow_0003d8f0;
    *(size_t *)((int)piVar9 + iVar16 + 0x14) = Args.NumElements;
    *(Node ***)((int)piVar9 + iVar16 + 0x10) = Args.Elements;
LAB_0001f8ce:
    return (Node *)((int)piVar9 + iVar16 + 8);
  case 'L':
  case 'M':
    if ((pp_Var15 < (_func_int **)0x2) || (*(char *)((int)&pAVar4->First + 1) != 'Z')) {
      pNVar10 = parseExprPrimary(this);
      return pNVar10;
    }
                    /* Unresolved local var: Node * Arg@[???] */
    *in_ECX = (int)((int)&pAVar4->First + 2);
    pNVar10 = parseEncoding(in_stack_ffffffc4,SUB41(in_stack_ffffffc8,0));
    goto LAB_0001f80a;
  case 'N':
  case 'O':
  case 'P':
  case 'Q':
  case 'R':
  case 'S':
  case 'V':
  case 'W':
    goto switchD_0001f630_caseD_4e;
  case 'T':
  case 'U':
                    /* Unresolved local var: Node * Param@[???]
                       Unresolved local var: Node * Arg@[???] */
    if (*(char *)&pAVar4->First == 'T') {
      Params = (TemplateParamList *)0x0;
      if ((_func_int **)0x1 < pp_Var15) {
        Params = (TemplateParamList *)(int)*(char *)((int)&pAVar4->First + 1);
      }
                    /* Unresolved local var: char * __r@[???]
                       Unresolved local var: char __value_buffer@[DW_OP_reg1(ECX)] */
      this_00 = "yptnk";
      pcVar7 = memchr("yptnk",(int)Params,5);
      if (pcVar7 != (char *)0x0 && pcVar7 != "") {
        pNVar10 = parseTemplateParamDecl
                            ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)this_00,Params);
        if (pNVar10 == (Node *)0x0) {
          return (Node *)0x0;
        }
        pNVar8 = parseTemplateArg((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                                   *)this_00);
        if (pNVar8 == (Node *)0x0) {
          return (Node *)0x0;
        }
        piVar13 = (int *)in_ECX[0x466];
        iVar16 = piVar13[1];
        piVar9 = piVar13;
        if (iVar16 - 0xfe8U < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
          piVar9 = malloc(0x1000);
          if (piVar9 == (int *)0x0) goto LAB_0001f8df;
          *piVar9 = (int)piVar13;
          piVar9[1] = 0;
          in_ECX[0x466] = (int)piVar9;
          iVar16 = 0;
        }
        piVar9[1] = iVar16 + 0x10;
        *(undefined1 *)((int)piVar9 + iVar16 + 0xc) = 0x22;
        *(ushort *)((int)piVar9 + iVar16 + 0xd) =
             *(ushort *)((int)piVar9 + iVar16 + 0xd) & 0xf000 | 0x540;
        *(undefined ***)((int)piVar9 + iVar16 + 8) = &PTR_hasRHSComponentSlow_0003d92c;
        *(Node **)((int)piVar9 + iVar16 + 0x10) = pNVar10;
        *(Node **)((int)piVar9 + iVar16 + 0x14) = pNVar8;
        goto LAB_0001f8ce;
      }
    }
switchD_0001f630_caseD_4e:
    pNVar10 = parseType(this);
    return pNVar10;
  case 'X':
  case 'Y':
                    /* Unresolved local var: Node * Arg@[???] */
    *in_ECX = (int)((int)&pAVar4->First + 1);
    pNVar10 = parseExpr(in_stack_ffffffc4);
LAB_0001f80a:
    if (pNVar10 == (Node *)0x0) {
      return (Node *)0x0;
    }
    pcVar7 = (char *)*in_ECX;
    if (pcVar7 == (char *)in_ECX[1]) {
      return (Node *)0x0;
    }
    if (*pcVar7 == 'E') {
      *in_ECX = (int)(pcVar7 + 1);
      return pNVar10;
    }
    return (Node *)0x0;
  case 'Z':
  case '[':
    goto switchD_00021d66_caseD_61;
  case '\\':
  case ']':
    local_14 = (Node *)0x1;
    goto switchD_00021d66_caseD_61;
  case '^':
  case '_':
  case 'b':
  case 'c':
  case 'd':
  case 'e':
  case 'f':
  case 'g':
  case 'h':
  case 'i':
  case 'l':
  case 'm':
  case 'n':
  case 'o':
  case 'p':
  case 'q':
  case 'r':
  case 's':
  case 't':
  case 'u':
  case 'x':
  case 'y':
  case 'z':
  case '{':
  case '|':
  case '}':
    goto switchD_00021d66_caseD_63;
  case '`':
  case 'a':
    local_14 = (Node *)0x5;
    goto switchD_00021d66_caseD_61;
  case 'j':
  case 'k':
    local_14 = (Node *)0x3;
    goto switchD_00021d66_caseD_61;
  case 'v':
  case 'w':
    local_14 = (Node *)0x4;
    goto switchD_00021d66_caseD_61;
  case '~':
  case '\x7f':
    local_14 = (Node *)0x2;
switchD_00021d66_caseD_61:
    *piVar13 = (&UINT_00011f2c)[uVar2] + 0x3e0e6;
    piVar9 = (int *)piVar13[0x466];
    iVar16 = piVar9[1];
    piVar11 = piVar9;
    if (iVar16 - 0xfe8U < 0xfffff008) {
      in_stack_ffffffc4 =
           (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)0x1000;
      piVar11 = malloc(0x1000);
      if (piVar11 == (int *)0x0) {
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *piVar11 = (int)piVar9;
      piVar11[1] = 0;
      piVar13[0x466] = (int)piVar11;
      iVar16 = 0;
    }
    piVar11[1] = iVar16 + 0x10;
    *(undefined1 *)((int)piVar11 + iVar16 + 0xc) = 0x30;
    *(ushort *)((int)piVar11 + iVar16 + 0xd) =
         *(ushort *)((int)piVar11 + iVar16 + 0xd) & 0xf000 | 0x540;
    *(Node **)((int)piVar11 + iVar16 + 0x10) = local_14;
    *(undefined ***)((int)piVar11 + iVar16 + 8) = &PTR_hasRHSComponentSlow_0003d620;
    local_14 = (Node *)((int)piVar11 + iVar16 + 8);
    pNVar10 = parseAbiTags(in_stack_ffffffc4,(Node *)in_stack_ffffffc8);
    if (pNVar10 != local_14) {
      puVar18 = (undefined4 *)piVar13[0x26];
      if (puVar18 == (undefined4 *)piVar13[0x27]) {
        piVar9 = (int *)piVar13[0x25];
        sVar19 = (int)puVar18 - (int)piVar9;
        if (piVar9 == piVar13 + 0x28) {
          pvVar3 = malloc(sVar19 * 2);
          if (pvVar3 == (void *)0x0) goto LAB_00021f8a;
          memmove(pvVar3,piVar9,sVar19);
          piVar13[0x25] = (int)pvVar3;
        }
        else {
          pvVar3 = realloc(piVar9,sVar19 * 2);
          piVar13[0x25] = (int)pvVar3;
          if (pvVar3 == (void *)0x0) {
LAB_00021f8a:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        puVar18 = (undefined4 *)((int)pvVar3 + sVar19);
        piVar13[0x27] = (int)((int)pvVar3 + ((int)sVar19 >> 1) * 4);
      }
      piVar13[0x26] = (int)(puVar18 + 1);
      *puVar18 = pNVar10;
      local_14 = pNVar10;
    }
switchD_00021d66_caseD_63:
    return local_14;
  case -0x80:
  case -0x7f:
    pNVar10 = (Node *)((int)&local_1c->First + 2);
    local_14->_vptr_Node = (_func_int **)pNVar10;
    if ((pNStack_2c == pNVar10) || (9 < (int)*(char *)&pNVar10->_vptr_Node - 0x30U)) {
      Args.NumElements = (size_t)parseExpr(in_stack_ffffffc4);
      if ((Node *)Args.NumElements == (Node *)0x0) goto switchD_0001e92b_default;
    }
    else {
      pNVar8 = (Node *)((int)&local_1c->First + 2);
      pNVar17 = pNVar10;
      do {
        if (9 < (int)*(char *)&pNVar17->_vptr_Node - 0x30U) goto LAB_0001e7be;
        pNVar17 = (Node *)((int)&pNVar17->_vptr_Node + 1);
        local_14->_vptr_Node = (_func_int **)pNVar17;
        pNVar8 = (Node *)((int)&pNVar8->_vptr_Node + 1);
      } while (pNVar17 != pNStack_2c);
      pNVar8 = pNStack_2c;
LAB_0001e7be:
      Args.Elements = (Node **)((int)pNVar8 - (int)pNVar10);
      pNStack_28 = pNVar10;
      Args.NumElements =
           (size_t)make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                             (in_stack_ffffffc4,
                              (basic_string_view<char,_std::__1::char_traits<char>_> *)
                              in_stack_ffffffc8);
    }
    pp_Var15 = local_14->_vptr_Node;
    if ((pp_Var15 == *(_func_int ***)&local_14->K) || (*(char *)pp_Var15 != '_'))
    goto switchD_0001e92b_default;
    local_14->_vptr_Node = (_func_int **)((int)pp_Var15 + 1);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::BitIntType,_(anonymous_namespace)::itanium_demangle::Node_*&,_bool_&>
                          ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                            *)((int)register0x00000010 + -0x2d),(Node **)in_stack_ffffffc8,
                           (bool *)in_stack_ffffffcc);
    goto LAB_0001e129;
  case -0x68:
  case -0x67:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[5]>
                          (in_stack_ffffffc4,(char (*) [5])in_stack_ffffffc8);
    break;
  case -100:
  case -99:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                          (in_stack_ffffffc4,(char (*) [15])in_stack_ffffffc8);
    break;
  case -0x62:
  case -0x61:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[10]>
                          (in_stack_ffffffc4,(char (*) [10])in_stack_ffffffc8);
    break;
  case -0x60:
  case -0x5f:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[11]>
                          (in_stack_ffffffc4,(char (*) [11])in_stack_ffffffc8);
    break;
  case -0x5e:
  case -0x5d:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[10]>
                          (in_stack_ffffffc4,(char (*) [10])in_stack_ffffffc8);
    break;
  case -0x5a:
  case -0x59:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[5]>
                          (in_stack_ffffffc4,(char (*) [5])in_stack_ffffffc8);
    break;
  case -0x58:
  case -0x57:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[9]>
                          (in_stack_ffffffc4,(char (*) [9])in_stack_ffffffc8);
    break;
  case -0x54:
  case -0x53:
    pNStack_28 = (Node *)((int)local_18 + -0x2ccb7);
    Args.Elements = (Node **)0xf;
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    Args.NumElements = (size_t)parseName(in_stack_ffffffc4,(NameState *)in_stack_ffffffc8);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)0x0;
    if ((Node *)Args.NumElements != (Node *)0x0) {
      pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&>
                            ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)&pNStack_28,(Node **)in_stack_ffffffc8,in_stack_ffffffcc);
    }
    break;
  case -0x4e:
  case -0x4d:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                          (in_stack_ffffffc4,(char (*) [15])in_stack_ffffffc8);
    break;
  case -0x4c:
  case -0x4b:
  case -0x3c:
  case -0x3b:
  case -0x3a:
  case -0x39:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseFunctionType(in_stack_ffffffc4);
    goto LAB_0001e121;
  case -0x4a:
  case -0x49:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pNStack_28 = parseType(in_stack_ffffffc4);
    if (pNStack_28 != (Node *)0x0) {
      pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)make<(anonymous_namespace)::itanium_demangle::ParameterPackExpansion,_(anonymous_namespace)::itanium_demangle::Node_*&>
                            (in_stack_ffffffc4,(Node **)in_stack_ffffffc8);
      goto LAB_0001e129;
    }
    goto switchD_0001e92b_default;
  case -0x44:
  case -0x43:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[9]>
                          (in_stack_ffffffc4,(char (*) [9])in_stack_ffffffc8);
    break;
  case -0x42:
  case -0x41:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseDecltype(in_stack_ffffffc4);
    goto LAB_0001e121;
  case -0x40:
  case -0x3f:
    local_14->_vptr_Node = (_func_int **)((int)&local_1c->First + 2);
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[8]>
                          (in_stack_ffffffc4,(char (*) [8])in_stack_ffffffc8);
    break;
  case -0x3e:
  case -0x3d:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)parseVectorType(in_stack_ffffffc4);
LAB_0001e121:
    if (pAVar4 == (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *)0x0) {
switchD_0001e92b_default:
      pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                *)0x0;
    }
    else {
LAB_0001e129:
      pp_Var15 = local_14[0x13]._vptr_Node;
      if (pp_Var15 == *(_func_int ***)&local_14[0x13].K) {
        pNVar10 = *(Node **)&local_14[0x12].K;
        sVar19 = (int)pp_Var15 - (int)pNVar10;
        if (pNVar10 == local_14 + 0x14) {
          pvVar3 = malloc(sVar19 * 2);
          if (pvVar3 == (void *)0x0) goto LAB_0001ed05;
          memmove(pvVar3,pNVar10,sVar19);
          *(void **)&local_14[0x12].K = pvVar3;
        }
        else {
          pvVar3 = realloc(pNVar10,sVar19 * 2);
          *(void **)&local_14[0x12].K = pvVar3;
          if (pvVar3 == (void *)0x0) {
LAB_0001ed05:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        pp_Var15 = (_func_int **)((int)pvVar3 + sVar19);
        *(void **)&local_14[0x13].K = (void *)((int)pvVar3 + ((int)sVar19 >> 1) * 4);
      }
      local_14[0x13]._vptr_Node = pp_Var15 + 1;
      *pp_Var15 = (_func_int *)pAVar4;
    }
    break;
  case -0x38:
  case -0x37:
    goto LAB_0001ec0a;
  case -0x36:
  case -0x35:
    goto LAB_0001ec43;
  case -0x32:
  case -0x31:
    goto LAB_0001ec85;
  case -0x30:
  case -0x2f:
    goto LAB_0001ecdd;
  case -0x24:
  case -0x23:
    goto LAB_0001ecf3;
  case -0x22:
  case -0x21:
    goto LAB_0001ec9b;
  case -0x20:
  case -0x1f:
    goto LAB_0001ec0a;
  case -0x1e:
  case -0x1d:
LAB_0001ec43:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[21]>
                          (in_stack_ffffffc4,(char (*) [21])in_stack_ffffffc8);
    break;
  case -0x1a:
  case -0x19:
LAB_0001ec85:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[17]>
                          (in_stack_ffffffc4,(char (*) [17])in_stack_ffffffc8);
    break;
  case -0x18:
  case -0x17:
LAB_0001ecdd:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[26]>
                          (in_stack_ffffffc4,(char (*) [26])in_stack_ffffffc8);
    break;
  case -0xc:
  case -0xb:
LAB_0001ecf3:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[18]>
                          (in_stack_ffffffc4,(char (*) [18])in_stack_ffffffc8);
    break;
  case -10:
  case -9:
LAB_0001ec9b:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[27]>
                          (in_stack_ffffffc4,(char (*) [27])in_stack_ffffffc8);
    break;
  case -8:
  case -7:
LAB_0001eb15:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[7]>
                          (in_stack_ffffffc4,(char (*) [7])in_stack_ffffffc8);
    break;
  case -6:
  case -5:
LAB_0001ec30:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[16]>
                          (in_stack_ffffffc4,(char (*) [16])in_stack_ffffffc8);
    break;
  case -2:
  case -1:
LAB_0001ec0a:
    pAVar4 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *)make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[12]>
                          (in_stack_ffffffc4,(char (*) [12])in_stack_ffffffc8);
  }
  return (Node *)pAVar4;
switchD_0001f147_caseD_54:
  if (local_1c !=
      (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       *)0x0) {
    return (Node *)0x0;
  }
  pAVar6 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)parseTemplateParam(in_stack_ffffffc4);
  goto LAB_0001f326;
switchD_0001f147_caseD_49:
  if (local_1c ==
      (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       *)0x0) {
    return (Node *)0x0;
  }
  pNVar10 = parseTemplateArgs(in_stack_ffffffc4,SUB41(in_stack_ffffffc8,0));
  if (pNVar10 == (Node *)0x0) {
    return (Node *)0x0;
  }
  if (*(Kind *)&local_1c->Last == KNameWithTemplateArgs) {
    return (Node *)0x0;
  }
  if (sVar21 != 0) {
    *(undefined1 *)(sVar21 + 1) = 1;
  }
  pp_Var15 = local_14[0x233]._vptr_Node;
  p_Var14 = pp_Var15[1];
  pp_Var5 = pp_Var15;
  if (p_Var14 + -0xfe8 < (code *)0xfffff008) {
    in_stack_ffffffc4 =
         (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *)0x1000;
    pp_Var5 = malloc(0x1000);
    if (pp_Var5 == (_func_int **)0x0) {
LAB_0001f5ce:
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    *pp_Var5 = (_func_int *)pp_Var15;
    pp_Var5[1] = (_func_int *)0x0;
    local_14[0x233]._vptr_Node = pp_Var5;
    p_Var14 = (_func_int *)0x0;
  }
  pp_Var5[1] = p_Var14 + 0x10;
  *(code *)((int)pp_Var5 + (int)(p_Var14 + 0xc)) = (code)0x2d;
  *(ushort *)((int)pp_Var5 + (int)(p_Var14 + 0xd)) =
       *(ushort *)((int)pp_Var5 + (int)(p_Var14 + 0xd)) & 0xf000 | 0x540;
  *(undefined ***)((int)pp_Var5 + (int)(p_Var14 + 8)) = &PTR_hasRHSComponentSlow_0003d8b4;
  *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
    **)((int)pp_Var5 + (int)(p_Var14 + 0x10)) = local_1c;
  *(Node **)((int)pp_Var5 + (int)(p_Var14 + 0x14)) = pNVar10;
  pAVar6 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)((int)pp_Var5 + (int)(p_Var14 + 8));
  goto LAB_0001f32e;
switchD_0001f147_caseD_45:
  pAVar6 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *)parseUnqualifiedName
                        (local_1c,(NameState *)pAVar4,(Node *)in_stack_ffffffcc,
                         (ModuleName *)in_stack_ffffffd0);
  in_stack_ffffffc4 = local_1c;
  in_stack_ffffffc8 = pAVar4;
  goto LAB_0001f326;
}

