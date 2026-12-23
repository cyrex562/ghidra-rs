
/* DWARF original prototype: Node *
   parseType(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

Node * __thiscall
anon_unknown.dwarf_332d::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseType(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *this)

{
  char cVar1;
  Kind KVar2;
  undefined1 uVar3;
  int iVar4;
  Node *pNVar5;
  uint uVar6;
  _func_int **pp_Var7;
  uint uVar8;
  int iVar9;
  int iVar10;
  Node *pNVar11;
  void *__dest;
  Node *pNVar12;
  Node *in_ECX;
  _func_int *p_Var13;
  char *pcVar14;
  Node *pNVar15;
  size_t __n;
  _func_int **pp_Var16;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *in_stack_ffffffb4;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *this_00;
  NameState *in_stack_ffffffb8;
  basic_string_view<char,_std::__1::char_traits<char>_> *in_stack_ffffffbc;
  bool Signed;
  Node *local_2c;
  Node *TA;
  Node *local_24;
  Node *Dimension;
  Node *local_1c;
  undefined **local_18;
  Node *local_14;
  
                    /* Unresolved local var: Node * Result@[???] */
  pNVar11 = (Node *)in_ECX->_vptr_Node;
  local_2c = *(Node **)&in_ECX->K;
  pNVar15 = (Node *)((int)local_2c - (int)pNVar11);
  local_14 = in_ECX;
  if (pNVar15 == (Node *)0x0) {
switchD_0001d689_caseD_42:
    local_18 = &__DT_PLTGOT;
    pNVar11 = parseClassEnumType(in_stack_ffffffb4);
    goto LAB_0001e121;
  }
  cVar1 = *(char *)&pNVar11->_vptr_Node;
  switch(cVar1) {
  case 'A':
                    /* Unresolved local var: Node * Ty@[???] */
    pNVar15 = (Node *)((int)&pNVar11->_vptr_Node + 1);
    in_ECX->_vptr_Node = (_func_int **)pNVar15;
    Dimension = (Node *)0x0;
    if (local_2c == pNVar15) {
LAB_0001e688:
                    /* Unresolved local var: Node * DimExpr@[???] */
      pNVar15 = parseExpr(in_stack_ffffffb4);
      pNVar11 = (Node *)0x0;
      if (((pNVar15 != (Node *)0x0) &&
          (pp_Var16 = in_ECX->_vptr_Node, pp_Var16 != *(_func_int ***)&in_ECX->K)) &&
         (*(char *)pp_Var16 == '_')) {
        in_ECX->_vptr_Node = (_func_int **)((int)pp_Var16 + 1);
        Dimension = pNVar15;
        goto LAB_0001e6a9;
      }
    }
    else {
      if ((int)*(char *)&pNVar15->_vptr_Node - 0x30U < 10) {
        pNVar12 = pNVar15;
        do {
                    /* Unresolved local var: char * Tmp@[DW_OP_reg0(EAX)] */
          pNVar11 = (Node *)((int)&pNVar11->_vptr_Node + 1);
          if (9 < (int)*(char *)&pNVar12->_vptr_Node - 0x30U) goto LAB_0001dd02;
          pNVar12 = (Node *)((int)&pNVar12->_vptr_Node + 1);
          in_ECX->_vptr_Node = (_func_int **)pNVar12;
        } while (pNVar12 != local_2c);
        pNVar11 = local_2c;
LAB_0001dd02:
        local_24 = (Node *)((int)pNVar11 - (int)pNVar15);
        TA = pNVar15;
        Dimension = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                              (in_stack_ffffffb4,
                               (basic_string_view<char,_std::__1::char_traits<char>_> *)
                               in_stack_ffffffb8);
        pp_Var16 = in_ECX->_vptr_Node;
        pNVar11 = (Node *)0x0;
        if ((pp_Var16 == *(_func_int ***)&in_ECX->K) || (*(char *)pp_Var16 != '_'))
        goto LAB_0001e6c7;
        in_ECX->_vptr_Node = (_func_int **)((int)pp_Var16 + 1);
      }
      else {
        if (*(char *)&pNVar15->_vptr_Node != '_') goto LAB_0001e688;
        in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      }
LAB_0001e6a9:
      TA = parseType(in_stack_ffffffb4);
      if (TA == (Node *)0x0) goto LAB_0001e6cf;
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::ArrayType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                          ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                            *)&Dimension,(Node **)in_stack_ffffffb8,(Node **)in_stack_ffffffbc);
    }
LAB_0001e6c7:
    local_18 = &__DT_PLTGOT;
    goto LAB_0001e121;
  default:
    goto switchD_0001d689_caseD_42;
  case 'C':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    TA = parseType(in_stack_ffffffb4);
    if (TA == (Node *)0x0) goto switchD_0001e92b_default;
    local_18 = &__DT_PLTGOT;
    pNVar11 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_const_char_(&)[9]>
                        (in_stack_ffffffb4,(Node **)in_stack_ffffffb8,
                         (char (*) [9])in_stack_ffffffbc);
    goto LAB_0001e129;
  case 'D':
    pNVar12 = (Node *)0x0;
    if (pNVar15 < (Node *)0x2) {
      return (Node *)0x0;
    }
    local_18 = &__DT_PLTGOT;
    cVar1 = *(char *)((int)&pNVar11->_vptr_Node + 1);
    local_1c = pNVar11;
    switch(cVar1) {
    case 'A':
                    /* Unresolved local var: char c@[???] */
      if (pNVar15 == (Node *)0x2) {
LAB_0001ea97:
        in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 3);
        return (Node *)0x0;
      }
      uVar3 = *(undefined1 *)((int)&pNVar11->_vptr_Node + 2);
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 3);
      switch(uVar3) {
      case 0x69:
        break;
      case 0x6a:
LAB_0001ec30:
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[16]>
                            (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
        return pNVar11;
      default:
        goto switchD_0001f630_caseD_2;
      case 0x6c:
LAB_0001ec0a:
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[12]>
                            (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
        return pNVar11;
      case 0x6d:
LAB_0001ec43:
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[21]>
                            (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
        return pNVar11;
      case 0x73:
LAB_0001ec59:
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[13]>
                            (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
        return pNVar11;
      case 0x74:
LAB_0001ec1d:
        pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[22]>
                            (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
        goto switchD_0001f630_caseD_2;
      }
      goto LAB_0001eb15;
    case 'B':
    case 'U':
      Signed = cVar1 == 'B';
      pNVar15 = (Node *)((int)&pNVar11->_vptr_Node + 2);
      in_ECX->_vptr_Node = (_func_int **)pNVar15;
      if ((local_2c == pNVar15) || (9 < (int)*(char *)&pNVar15->_vptr_Node - 0x30U)) {
        Dimension = parseExpr(in_stack_ffffffb4);
        if (Dimension == (Node *)0x0) goto switchD_0001e92b_default;
      }
      else {
                    /* Unresolved local var: char * Tmp@[DW_OP_reg0(EAX)] */
        local_24 = (Node *)((int)&pNVar11->_vptr_Node + 2);
        pNVar11 = pNVar15;
        do {
          if (9 < (int)*(char *)&pNVar11->_vptr_Node - 0x30U) goto LAB_0001e7be;
          pNVar11 = (Node *)((int)&pNVar11->_vptr_Node + 1);
          in_ECX->_vptr_Node = (_func_int **)pNVar11;
          local_24 = (Node *)((int)&local_24->_vptr_Node + 1);
        } while (pNVar11 != local_2c);
        local_24 = local_2c;
LAB_0001e7be:
        local_24 = (Node *)((int)local_24 - (int)pNVar15);
        TA = pNVar15;
        Dimension = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                              (in_stack_ffffffb4,
                               (basic_string_view<char,_std::__1::char_traits<char>_> *)
                               in_stack_ffffffb8);
      }
      pp_Var16 = in_ECX->_vptr_Node;
      if ((pp_Var16 != *(_func_int ***)&in_ECX->K) && (*(char *)pp_Var16 == '_')) {
        in_ECX->_vptr_Node = (_func_int **)((int)pp_Var16 + 1);
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::BitIntType,_(anonymous_namespace)::itanium_demangle::Node_*&,_bool_&>
                            ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)&Signed,(Node **)in_stack_ffffffb8,(bool *)in_stack_ffffffbc);
        goto LAB_0001e129;
      }
      goto switchD_0001e92b_default;
    case 'F':
      pNVar15 = (Node *)((int)&pNVar11->_vptr_Node + 2);
      in_ECX->_vptr_Node = (_func_int **)pNVar15;
                    /* Unresolved local var: size_type __rlen@[???] */
      if (((char *)0x2 < (char *)((int)local_2c - (int)pNVar15)) &&
         (pNVar11->K == (KNewExpr|KTemplateParamQualifiedArg) &&
          *(short *)&pNVar15->_vptr_Node == 0x3631)) {
        in_ECX->_vptr_Node = (_func_int **)&pNVar11->field_0x5;
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[16]>
                            (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
        return pNVar11;
      }
                    /* Unresolved local var: char * Tmp@[???] */
      if (local_2c == pNVar15) {
        TA = (Node *)0x0;
        local_24 = (Node *)0x0;
      }
      else {
        TA = (Node *)0x0;
        local_24 = (Node *)(char *)0x0;
        if ((int)*(char *)&pNVar15->_vptr_Node - 0x30U < 10) {
          local_1c = (Node *)((int)&pNVar11->_vptr_Node + 3);
          local_24 = (Node *)0x0;
          do {
            TA = pNVar15;
            if (9 < (int)*(char *)((int)local_24 + (int)&pNVar15->_vptr_Node) - 0x30U) {
              goto LAB_0001eb45;
            }
            in_ECX->_vptr_Node = (_func_int **)((int)local_24 + (int)&local_1c->_vptr_Node);
            pNVar12 = (Node *)((undefined1 *)((int)&pNVar11->_vptr_Node + 3) + (int)local_24);
            local_24 = (Node *)((int)local_24 + 1);
          } while (pNVar12 != local_2c);
          local_24 = (Node *)((int)local_2c - (int)pNVar15);
        }
      }
LAB_0001eb45:
      TA = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_>
                     (in_stack_ffffffb4,
                      (basic_string_view<char,_std::__1::char_traits<char>_> *)in_stack_ffffffb8);
      pp_Var16 = in_ECX->_vptr_Node;
      if (pp_Var16 != *(_func_int ***)&in_ECX->K) {
        if (*(char *)pp_Var16 == '_') {
          in_ECX->_vptr_Node = (_func_int **)((int)pp_Var16 + 1);
          pNVar11 = make<(anonymous_namespace)::itanium_demangle::BinaryFPType,_(anonymous_namespace)::itanium_demangle::Node_*&>
                              (in_stack_ffffffb4,(Node **)in_stack_ffffffb8);
          return pNVar11;
        }
        return (Node *)0x0;
      }
      goto switchD_0001e92b_default;
    case 'K':
    case 'k':
      TA = (Node *)" decltype(auto)";
      if (cVar1 == 'k') {
        TA = (Node *)" auto";
      }
      local_24 = (Node *)0xf;
      if (cVar1 == 'k') {
        local_24 = (Node *)0x5;
      }
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      Dimension = parseName(in_stack_ffffffb4,in_stack_ffffffb8);
      pNVar12 = (Node *)0x0;
      if (Dimension != (Node *)0x0) {
        pNVar12 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&>
                            ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)&TA,(Node **)in_stack_ffffffb8,in_stack_ffffffbc);
      }
      break;
    case 'O':
    case 'o':
    case 'w':
    case 'x':
      pNVar11 = parseFunctionType(in_stack_ffffffb4);
      goto LAB_0001e121;
    case 'R':
                    /* Unresolved local var: char c@[???] */
      if (pNVar15 == (Node *)0x2) goto LAB_0001ea97;
      uVar3 = *(undefined1 *)((int)&pNVar11->_vptr_Node + 2);
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 3);
      switch(uVar3) {
      case 0x69:
        break;
      case 0x6a:
        goto LAB_0001ec30;
      default:
        goto switchD_0001f630_caseD_2;
      case 0x6c:
        goto LAB_0001ec0a;
      case 0x6d:
        goto LAB_0001ec43;
      case 0x73:
        goto LAB_0001ec59;
      case 0x74:
        goto LAB_0001ec1d;
      }
LAB_0001eb15:
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[7]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'S':
      pNVar15 = (Node *)((int)&pNVar11->_vptr_Node + 2);
      in_ECX->_vptr_Node = (_func_int **)pNVar15;
      uVar8 = (int)local_2c - (int)pNVar15;
      if (local_2c == pNVar15) {
        return (Node *)0x0;
      }
      if (uVar8 < 2) {
        return (Node *)0x0;
      }
      if (*(char *)&pNVar15->_vptr_Node != 'D') {
        return (Node *)0x0;
      }
      cVar1 = *(char *)((int)&pNVar11->_vptr_Node + 3);
      if (cVar1 == 'R') {
                    /* Unresolved local var: char c@[???] */
        if (uVar8 < 3) {
LAB_0001ebb5:
          in_ECX->_vptr_Node = (_func_int **)&pNVar11->field_0x5;
        }
        else {
          KVar2 = pNVar11->K;
          in_ECX->_vptr_Node = (_func_int **)&pNVar11->field_0x5;
          pNVar12 = (Node *)0x0;
          switch(KVar2) {
          case KNewExpr|KTemplateArgumentPack:
            goto LAB_0001ec0a;
          case KNewExpr|KParameterPackExpansion:
            goto LAB_0001ec43;
          case KNewExpr|KTemplateArgs:
          case KNewExpr|KGlobalQualifiedName:
          case KNewExpr|KExpandedSpecialSubstitution:
          case KNewExpr|KSpecialSubstitution:
          case KNewExpr|KCtorDtorName:
          case KNewExpr|KDtorName:
            goto switchD_0001f630_caseD_2;
          case KNewExpr|KForwardTemplateReference:
LAB_0001ec85:
            pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[17]>
                                (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
            return pNVar11;
          case KNewExpr|KNameWithTemplateArgs:
LAB_0001ecdd:
            pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[26]>
                                (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
            return pNVar11;
          case KNewExpr|KUnnamedTypeName:
LAB_0001ecf3:
            pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[18]>
                                (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
            return pNVar11;
          case KNewExpr|KClosureTypeName:
LAB_0001ec9b:
            pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[27]>
                                (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
            goto switchD_0001f630_caseD_2;
          }
        }
      }
      else if (cVar1 == 'A') {
                    /* Unresolved local var: char c@[???] */
        if (uVar8 < 3) goto LAB_0001ebb5;
        KVar2 = pNVar11->K;
        in_ECX->_vptr_Node = (_func_int **)&pNVar11->field_0x5;
        pNVar12 = (Node *)0x0;
        switch(KVar2) {
        case KNewExpr|KTemplateArgumentPack:
          goto LAB_0001ec0a;
        case KNewExpr|KParameterPackExpansion:
          goto LAB_0001ec43;
        case KNewExpr|KTemplateArgs:
        case KNewExpr|KGlobalQualifiedName:
        case KNewExpr|KExpandedSpecialSubstitution:
        case KNewExpr|KSpecialSubstitution:
        case KNewExpr|KCtorDtorName:
        case KNewExpr|KDtorName:
          goto switchD_0001f630_caseD_2;
        case KNewExpr|KForwardTemplateReference:
          goto LAB_0001ec85;
        case KNewExpr|KNameWithTemplateArgs:
          goto LAB_0001ecdd;
        case KNewExpr|KUnnamedTypeName:
          goto LAB_0001ecf3;
        case KNewExpr|KClosureTypeName:
          goto LAB_0001ec9b;
        }
      }
      goto switchD_0001e92b_default;
    case 'T':
    case 't':
      pNVar11 = parseDecltype(in_stack_ffffffb4);
      goto LAB_0001e121;
    case 'a':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[5]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'c':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'd':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[10]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'e':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[11]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'f':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[10]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'h':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[5]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'i':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[9]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'n':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[15]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'p':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      TA = parseType(in_stack_ffffffb4);
      if (TA != (Node *)0x0) {
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::ParameterPackExpansion,_(anonymous_namespace)::itanium_demangle::Node_*&>
                            (in_stack_ffffffb4,(Node **)in_stack_ffffffb8);
        goto LAB_0001e129;
      }
      goto switchD_0001e92b_default;
    case 's':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[9]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'u':
      in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 2);
      pNVar12 = make<(anonymous_namespace)::itanium_demangle::NameType,_const_char_(&)[8]>
                          (in_stack_ffffffb4,&in_stack_ffffffb8->CtorDtorConversion);
      break;
    case 'v':
      pNVar11 = parseVectorType(in_stack_ffffffb4);
      goto LAB_0001e121;
    }
    break;
  case 'F':
    goto switchD_0001d689_caseD_46;
  case 'G':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    TA = parseType(in_stack_ffffffb4);
    if (TA != (Node *)0x0) {
      local_18 = &__DT_PLTGOT;
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::PostfixQualifiedType,_(anonymous_namespace)::itanium_demangle::Node_*&,_const_char_(&)[11]>
                          (in_stack_ffffffb4,(Node **)in_stack_ffffffb8,
                           (char (*) [11])in_stack_ffffffbc);
      goto LAB_0001e129;
    }
    goto switchD_0001e92b_default;
  case 'K':
  case 'V':
  case 'r':
                    /* Unresolved local var: uintptr_t AfterQuals@[???] */
    pNVar12 = (Node *)(uint)(cVar1 == 'r');
    if (pNVar12 < pNVar15) {
      pNVar5 = (Node *)((cVar1 == 'r') + 1);
      if (*(char *)((int)&pNVar12->_vptr_Node + (int)&pNVar11->_vptr_Node) != 'V') {
        pNVar5 = pNVar12;
      }
      if (pNVar5 < pNVar15) {
        pNVar5 = (Node *)((int)&pNVar5->_vptr_Node +
                         (uint)(*(char *)((int)&pNVar5->_vptr_Node + (int)&pNVar11->_vptr_Node) ==
                               'K'));
      }
      local_2c = pNVar12;
      if (pNVar5 < pNVar15) {
        cVar1 = *(char *)((int)&pNVar5->_vptr_Node + (int)&pNVar11->_vptr_Node);
        if (cVar1 == 'F') {
switchD_0001d689_caseD_46:
          local_18 = &__DT_PLTGOT;
          pNVar11 = parseFunctionType(in_stack_ffffffb4);
          goto LAB_0001e121;
        }
        if ((cVar1 == 'D') && (pNVar12 = (Node *)((int)&pNVar5->_vptr_Node + 1), pNVar12 < pNVar15))
        {
          uVar6 = (uint)*(byte *)((int)&pNVar12->_vptr_Node + (int)&pNVar11->_vptr_Node);
          uVar8 = uVar6 - 0x6f;
          if (((uVar8 < 10) && ((0x301U >> (uVar8 & 0x1f) & 1) != 0)) || (uVar6 == 0x4f))
          goto switchD_0001d689_caseD_46;
        }
      }
    }
  case 'U':
    local_18 = &__DT_PLTGOT;
    pNVar11 = parseQualifiedType(in_stack_ffffffb4);
LAB_0001e121:
    if (pNVar11 != (Node *)0x0) {
LAB_0001e129:
      pp_Var16 = local_14[0x13]._vptr_Node;
      local_2c = pNVar11;
      if (pp_Var16 == *(_func_int ***)&local_14[0x13].K) {
        pNVar11 = *(Node **)&local_14[0x12].K;
        __n = (int)pp_Var16 - (int)pNVar11;
                    /* Unresolved local var: size_t S@[???] */
        if (pNVar11 == local_14 + 0x14) {
                    /* Unresolved local var: Node * * Tmp@[???] */
          __dest = malloc(__n * 2);
          if (__dest == (void *)0x0) goto LAB_0001ed05;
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
          memmove(__dest,pNVar11,__n);
          *(void **)&local_14[0x12].K = __dest;
        }
        else {
          __dest = realloc(pNVar11,__n * 2);
          *(void **)&local_14[0x12].K = __dest;
          if (__dest == (void *)0x0) {
LAB_0001ed05:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        pp_Var16 = (_func_int **)((int)__dest + __n);
        *(void **)&local_14[0x13].K = (void *)((int)__dest + ((int)__n >> 1) * 4);
      }
      local_14[0x13]._vptr_Node = pp_Var16 + 1;
      *pp_Var16 = (_func_int *)local_2c;
      return local_2c;
    }
    goto switchD_0001e92b_default;
  case 'M':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    TA = parseType(in_stack_ffffffb4);
    if ((TA != (Node *)0x0) && (Dimension = parseType(in_stack_ffffffb4), Dimension != (Node *)0x0))
    {
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::PointerToMemberType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                          ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                            *)&Dimension,(Node **)in_stack_ffffffb8,(Node **)in_stack_ffffffbc);
      local_18 = &__DT_PLTGOT;
      goto LAB_0001e121;
    }
LAB_0001e6cf:
    pNVar11 = (Node *)0x0;
    local_18 = &__DT_PLTGOT;
    goto LAB_0001e121;
  case 'O':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    TA = parseType(in_stack_ffffffb4);
    if (TA != (Node *)0x0) {
      Dimension = (Node *)0x1;
LAB_0001e41a:
      local_18 = &__DT_PLTGOT;
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::ReferenceType,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::ReferenceKind>
                          ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                            *)&Dimension,(Node **)in_stack_ffffffb8,
                           (ReferenceKind *)in_stack_ffffffbc);
      goto LAB_0001e129;
    }
    goto switchD_0001e92b_default;
  case 'P':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    TA = parseType(in_stack_ffffffb4);
    if (TA != (Node *)0x0) {
      local_18 = &__DT_PLTGOT;
      pNVar11 = make<(anonymous_namespace)::itanium_demangle::PointerType,_(anonymous_namespace)::itanium_demangle::Node_*&>
                          (in_stack_ffffffb4,(Node **)in_stack_ffffffb8);
      goto LAB_0001e129;
    }
    goto switchD_0001e92b_default;
  case 'R':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    TA = parseType(in_stack_ffffffb4);
    if (TA != (Node *)0x0) {
      Dimension = (Node *)0x0;
      goto LAB_0001e41a;
    }
    goto switchD_0001e92b_default;
  case 'S':
    if (((Node *)0x1 < pNVar15) && (*(char *)((int)&pNVar11->_vptr_Node + 1) == 't'))
    goto switchD_0001d689_caseD_42;
    Dimension = (Node *)((uint)Dimension & 0xffffff00);
    this_00 = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
               *)&Dimension;
    pNVar11 = parseUnscopedName(this_00,in_stack_ffffffb8,(bool *)in_stack_ffffffbc);
    if (pNVar11 != (Node *)0x0) {
      if ((*(_func_int ***)&in_ECX->K == in_ECX->_vptr_Node) || (*(char *)in_ECX->_vptr_Node != 'I')
         ) {
        local_18 = &__DT_PLTGOT;
        if ((char)Dimension != '\0') {
          return pNVar11;
        }
      }
      else {
        if (((char)Dimension != '\0') && (in_ECX[0x30].K == KNodeArrayNode)) {
          return pNVar11;
        }
        if ((char)Dimension == '\0') {
          PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U>::push_back
                    ((PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U> *)this_00
                     ,(Node **)in_stack_ffffffb8);
        }
        TA = parseTemplateArgs(this_00,SUB41(in_stack_ffffffb8,0));
        if (TA == (Node *)0x0) goto switchD_0001e92b_default;
        local_18 = &__DT_PLTGOT;
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameWithTemplateArgs,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                            ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)&TA,(Node **)in_stack_ffffffb8,(Node **)in_stack_ffffffbc);
      }
      goto LAB_0001e129;
    }
    goto switchD_0001e92b_default;
  case 'T':
    if ((((Node *)0x1 < pNVar15) &&
        (uVar8 = *(byte *)((int)&pNVar11->_vptr_Node + 1) - 0x65, uVar8 < 0x11)) &&
       ((0x14001U >> (uVar8 & 0x1f) & 1) != 0)) goto switchD_0001d689_caseD_42;
    pNVar11 = parseTemplateParam(in_stack_ffffffb4);
    if (pNVar11 != (Node *)0x0) {
      local_18 = &__DT_PLTGOT;
      if (((in_ECX[0x30].K == KDotSuffix) && (*(_func_int ***)&in_ECX->K != in_ECX->_vptr_Node)) &&
         (*(char *)in_ECX->_vptr_Node == 'I')) {
        PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U>::push_back
                  ((PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U> *)
                   in_stack_ffffffb4,(Node **)in_stack_ffffffb8);
        TA = parseTemplateArgs(in_stack_ffffffb4,SUB41(in_stack_ffffffb8,0));
        if (TA == (Node *)0x0) goto switchD_0001e92b_default;
        pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameWithTemplateArgs,_(anonymous_namespace)::itanium_demangle::Node_*&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                            ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)&TA,(Node **)in_stack_ffffffb8,(Node **)in_stack_ffffffbc);
      }
      goto LAB_0001e129;
    }
    goto switchD_0001e92b_default;
  case 'a':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) {
LAB_0001ed00:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "signed char";
    goto LAB_0001e55a;
  case 'b':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "bool";
    goto LAB_0001e5e3;
  case 'c':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "char";
    goto LAB_0001e5e3;
  case 'd':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "double";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 6;
    break;
  case 'e':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "long double";
LAB_0001e55a:
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = pcVar14;
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 0xb;
    break;
  case 'f':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "float";
    goto LAB_0001e00b;
  case 'g':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "__float128";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 10;
    break;
  case 'h':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "unsigned char";
    goto LAB_0001e23d;
  case 'i':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "int";
    goto LAB_0001deb6;
  case 'j':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "unsigned int";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 0xc;
    break;
  case 'l':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "long";
    goto LAB_0001e5e3;
  case 'm':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "unsigned long";
LAB_0001e23d:
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = pcVar14;
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 0xd;
    break;
  case 'n':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "__int128";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 8;
    break;
  case 'o':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "unsigned __int128";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 0x11;
    break;
  case 's':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "short";
LAB_0001e00b:
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = pcVar14;
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 5;
    break;
  case 't':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "unsigned short";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 0xe;
    break;
  case 'u':
    local_18 = &__DT_PLTGOT;
    pNVar12 = (Node *)((int)&pNVar11->_vptr_Node + 1);
    in_ECX->_vptr_Node = (_func_int **)pNVar12;
                    /* Unresolved local var: size_t Int@[???] */
    if ((local_2c != pNVar12) && (0xf5 < (byte)(*(char *)&pNVar12->_vptr_Node - 0x3aU))) {
      iVar4 = 0;
      local_24 = (Node *)0x0;
      do {
        pNVar12 = local_24;
        iVar9 = iVar4;
        TA = (Node *)((int)&pNVar11->_vptr_Node + iVar9 + 2);
        in_ECX->_vptr_Node = (_func_int **)TA;
        iVar10 = (int)*(char *)((int)&pNVar11->_vptr_Node + iVar9 + 1);
        local_24 = (Node *)(iVar10 + -0x30 + (int)pNVar12 * 10);
        if (TA == local_2c) break;
        iVar4 = iVar9 + 1;
        local_1c = local_24;
      } while ((byte)(*(char *)&TA->_vptr_Node - 0x30U) < 10);
      if (local_24 <= (Node *)((int)pNVar15 + (-2 - iVar9))) {
        iVar10 = iVar10 + (int)pNVar12 * 10;
        pNVar15 = (Node *)((int)pNVar11 + iVar9 + -0x2e + iVar10);
        in_ECX->_vptr_Node = (_func_int **)pNVar15;
        if (local_24 != (Node *)0x0) {
          if ((pNVar15 == local_2c) || (*(char *)((int)pNVar11 + iVar9 + iVar10 + -0x2e) != 'I')) {
            pNVar11 = make<(anonymous_namespace)::itanium_demangle::NameType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&>
                                (in_stack_ffffffb4,
                                 (basic_string_view<char,_std::__1::char_traits<char>_> *)
                                 in_stack_ffffffb8);
          }
          else {
            in_ECX->_vptr_Node = (_func_int **)((int)pNVar11 + iVar9 + -0x2d + iVar10);
            Dimension = parseType(in_stack_ffffffb4);
            if (((Dimension == (Node *)0x0) ||
                (pp_Var16 = in_ECX->_vptr_Node, pp_Var16 == *(_func_int ***)&in_ECX->K)) ||
               (*(char *)pp_Var16 != 'E')) goto switchD_0001e92b_default;
            in_ECX->_vptr_Node = (_func_int **)((int)pp_Var16 + 1);
            pNVar11 = make<(anonymous_namespace)::itanium_demangle::TransformedType,_std::__1::basic_string_view<char,_std::__1::char_traits<char>_>_&,_(anonymous_namespace)::itanium_demangle::Node_*&>
                                ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                                  *)&Dimension,
                                 (basic_string_view<char,_std::__1::char_traits<char>_> *)
                                 in_stack_ffffffb8,(Node **)in_stack_ffffffbc);
          }
          goto LAB_0001e129;
        }
      }
    }
switchD_0001e92b_default:
    pNVar12 = (Node *)0x0;
    break;
  case 'v':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "void";
LAB_0001e5e3:
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = pcVar14;
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 4;
    break;
  case 'w':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "wchar_t";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 7;
    break;
  case 'x':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "long long";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 9;
    break;
  case 'y':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = "unsigned long long";
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 0x12;
    break;
  case 'z':
    in_ECX->_vptr_Node = (_func_int **)((int)&pNVar11->_vptr_Node + 1);
    pp_Var16 = in_ECX[0x233]._vptr_Node;
    p_Var13 = pp_Var16[1];
    pp_Var7 = pp_Var16;
    if (p_Var13 + -0xfe8 < (code *)0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
      pp_Var7 = malloc(0x1000);
      if (pp_Var7 == (_func_int **)0x0) goto LAB_0001ed00;
      *pp_Var7 = (_func_int *)pp_Var16;
      pp_Var7[1] = (_func_int *)0x0;
      local_14[0x233]._vptr_Node = pp_Var7;
      p_Var13 = (_func_int *)0x0;
    }
    pp_Var7[1] = p_Var13 + 0x10;
    pNVar12 = (Node *)((int)pp_Var7 + (int)(p_Var13 + 8));
    *(undefined1 *)((int)pp_Var7 + (int)(p_Var13 + 0xc)) = 8;
    *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) =
         *(ushort *)((int)pp_Var7 + (int)(p_Var13 + 0xd)) & 0xf000 | 0x540;
    *(undefined ***)((int)pp_Var7 + (int)(p_Var13 + 8)) = &PTR_hasRHSComponentSlow_0003c834;
    pcVar14 = "...";
LAB_0001deb6:
    *(char **)((int)pp_Var7 + (int)(p_Var13 + 0x10)) = pcVar14;
    *(undefined4 *)((int)pp_Var7 + (int)(p_Var13 + 0x14)) = 3;
  }
switchD_0001f630_caseD_2:
  return pNVar12;
}

