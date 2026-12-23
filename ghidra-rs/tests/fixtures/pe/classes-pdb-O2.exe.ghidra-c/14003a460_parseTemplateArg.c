
/* WARNING: Type propagation algorithm not settling */

Node * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::parseTemplateArg(AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                   *this)

{
  undefined8 *puVar1;
  char cVar2;
  uint uVar3;
  Node **ppNVar4;
  Node **ppNVar5;
  Node **_Memory;
  BlockMeta *pBVar6;
  char *pcVar7;
  Node **ppNVar8;
  char *pcVar9;
  Node *pNVar10;
  BlockMeta *pBVar11;
  Node *pNVar12;
  uint uVar13;
  int _Val;
  Node **ppNVar14;
  ulong64 uVar15;
  char *local_50;
  char *pcStack_48;
  
  pcVar7 = this->First;
  pcVar9 = this->Last;
  if (pcVar9 == pcVar7) goto switchD_14003a4aa_caseD_2;
  uVar13 = (int)*pcVar7 - 0x4aU >> 1 | (uint)(((int)*pcVar7 - 0x4aU & 1) != 0) << 0x1f;
  if (7 < uVar13) goto switchD_14003a4aa_caseD_2;
  uVar3 = (&switchD_14003a4aa::switchdataD_1400658c8)[uVar13];
  switch(uVar13) {
  case 0:
    pcVar7 = pcVar7 + 1;
    this->First = pcVar7;
    ppNVar4 = (this->Names).Last;
    ppNVar5 = (this->Names).First;
    while ((pcVar7 == pcVar9 || (*pcVar7 != 'E'))) {
      pNVar12 = parseTemplateArg(this);
      if (pNVar12 == (Node *)0x0) {
        return (Node *)0x0;
      }
      ppNVar14 = (this->Names).Last;
      if (ppNVar14 == (this->Names).Cap) {
        _Memory = (this->Names).First;
        uVar15 = (longlong)ppNVar14 - (longlong)_Memory;
        if (_Memory == (this->Names).Inline) {
          ppNVar8 = malloc(uVar15 * 2);
          if (ppNVar8 == (Node **)0x0) {
LAB_14003a7af:
                    /* WARNING: Subroutine does not return */
            abort();
          }
          memmoveFast((uchar *)ppNVar8,(uchar *)_Memory,uVar15);
          (this->Names).First = ppNVar8;
        }
        else {
          ppNVar8 = realloc(_Memory,uVar15 * 2);
          (this->Names).First = ppNVar8;
          if (ppNVar8 == (Node **)0x0) goto LAB_14003a7af;
        }
        ppNVar14 = (Node **)((longlong)ppNVar8 + uVar15);
        (this->Names).Cap = ppNVar8 + ((longlong)uVar15 >> 2);
      }
      (this->Names).Last = ppNVar14 + 1;
      *ppNVar14 = pNVar12;
      pcVar9 = this->Last;
      pcVar7 = this->First;
    }
    this->First = pcVar7 + 1;
    popTrailingNodeArray
              ((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                *)&local_50,(NodeArray *)this,(longlong)ppNVar4 - (longlong)ppNVar5 >> 3);
    pBVar6 = (this->ASTAllocator).Alloc.BlockList;
    uVar15 = pBVar6->Current;
    pBVar11 = pBVar6;
    if (uVar15 - 0xfd0 < 0xfffffffffffff010) {
      pBVar11 = malloc(0x1000);
      if (pBVar11 == (BlockMeta *)0x0) {
LAB_14003a7b4:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      pBVar11->Next = pBVar6;
      pBVar11->Current = 0;
      (this->ASTAllocator).Alloc.BlockList = pBVar11;
      uVar15 = 0;
    }
    pBVar11->Current = uVar15 + 0x20;
    *(undefined2 *)((longlong)&pBVar11[1].Current + uVar15) = 0x4029;
    *(byte *)((longlong)&pBVar11[1].Current + uVar15 + 2) =
         *(byte *)((longlong)&pBVar11[1].Current + uVar15 + 2) & 0xf0 | 5;
    *(undefined ***)((longlong)&pBVar11[1].Next + uVar15) = &PTR_hasRHSComponentSlow_1400641f0;
    puVar1 = (undefined8 *)((longlong)&pBVar11[2].Next + uVar15);
    *puVar1 = local_50;
    puVar1[1] = pcStack_48;
    return (Node *)((longlong)&pBVar11[1].Next + uVar15);
  case 1:
    if (((ulonglong)((longlong)pcVar9 - (longlong)pcVar7) < 2) || (pcVar7[1] != 'Z')) {
      pNVar12 = parseExprPrimary(this);
      return pNVar12;
    }
    this->First = pcVar7 + 2;
    pNVar12 = parseEncoding(this,(bool)((char)uVar3 + -0x38));
    if (pNVar12 == (Node *)0x0) {
      return (Node *)0x0;
    }
    pcVar9 = this->First;
    if (pcVar9 == this->Last) {
      return (Node *)0x0;
    }
    cVar2 = *pcVar9;
    break;
  case 5:
    if (*pcVar7 == 'T') {
      _Val = 0;
      if (1 < (ulonglong)((longlong)pcVar9 - (longlong)pcVar7)) {
        _Val = (int)pcVar7[1];
      }
      pcVar9 = memchr("yptnk",_Val,5);
      if (pcVar9 != (char *)0x0 && pcVar9 != "") {
        pNVar12 = parseTemplateParamDecl
                            (this,(PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8>
                                   *)0x0);
        if (pNVar12 == (Node *)0x0) {
          return (Node *)0x0;
        }
        pNVar10 = parseTemplateArg(this);
        if (pNVar10 == (Node *)0x0) {
          return (Node *)0x0;
        }
        pBVar6 = (this->ASTAllocator).Alloc.BlockList;
        uVar15 = pBVar6->Current;
        pBVar11 = pBVar6;
        if (uVar15 - 0xfd0 < 0xfffffffffffff010) {
          pBVar11 = malloc(0x1000);
          if (pBVar11 == (BlockMeta *)0x0) goto LAB_14003a7b4;
          pBVar11->Next = pBVar6;
          pBVar11->Current = 0;
          (this->ASTAllocator).Alloc.BlockList = pBVar11;
          uVar15 = 0;
        }
        pBVar11->Current = uVar15 + 0x20;
        *(undefined2 *)((longlong)&pBVar11[1].Current + uVar15) = 0x4022;
        *(byte *)((longlong)&pBVar11[1].Current + uVar15 + 2) =
             *(byte *)((longlong)&pBVar11[1].Current + uVar15 + 2) & 0xf0 | 5;
        *(undefined ***)((longlong)&pBVar11[1].Next + uVar15) = &PTR_hasRHSComponentSlow_1400642a8;
        *(Node **)((longlong)&pBVar11[2].Next + uVar15) = pNVar12;
        *(Node **)((longlong)&pBVar11[2].Current + uVar15) = pNVar10;
        return (Node *)((longlong)&pBVar11[1].Next + uVar15);
      }
    }
  default:
switchD_14003a4aa_caseD_2:
    pNVar12 = parseType(this);
    return pNVar12;
  case 7:
    this->First = pcVar7 + 1;
    pNVar12 = parseExpr(this);
    if (pNVar12 == (Node *)0x0) {
      return (Node *)0x0;
    }
    pcVar9 = this->First;
    if (pcVar9 == this->Last) {
      return (Node *)0x0;
    }
    cVar2 = *pcVar9;
  }
  if (cVar2 == 'E') {
    this->First = pcVar9 + 1;
    return pNVar12;
  }
  return (Node *)0x0;
}

