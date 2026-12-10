
/* DWARF original prototype: Node *
   parseTemplateArg(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

Node * __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseTemplateArg(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   *this)

{
  Node **ppNVar1;
  Node **ppNVar2;
  Node *pNVar3;
  Node **__dest;
  BlockMeta *pBVar4;
  char *pcVar5;
  Node *pNVar6;
  long lVar7;
  bool in_w1;
  uint uVar8;
  byte *pbVar9;
  size_t sVar10;
  undefined **ppuVar11;
  undefined1 uVar12;
  byte *pbVar13;
  Node **ppNVar14;
  size_t __n;
  Node **__ptr;
  BlockMeta *pBVar15;
  NodeArray NVar16;
  
  pbVar9 = (byte *)this->First;
  pbVar13 = (byte *)this->Last;
  if (pbVar13 != pbVar9) {
    uVar8 = *pbVar9 - 0x4a >> 1 | (uint)*pbVar9 << 0x1f;
    if ((int)uVar8 < 5) {
      if (uVar8 == 0) {
                    /* Unresolved local var: size_t ArgsBegin@[???]
                       Unresolved local var: NodeArray Args@[???] */
        ppNVar1 = (this->Names).First;
        ppNVar2 = (this->Names).Last;
        pbVar9 = pbVar9 + 1;
        this->First = (char *)pbVar9;
        while ((pbVar9 == pbVar13 || (*pbVar9 != 0x45))) {
          pNVar3 = parseTemplateArg(this);
          if (pNVar3 == (Node *)0x0) {
            return (Node *)0x0;
          }
          ppNVar14 = (this->Names).Last;
          if (ppNVar14 == (this->Names).Cap) {
            __ptr = (this->Names).First;
            __n = (long)ppNVar14 - (long)__ptr;
            if (__ptr == (this->Names).Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
              __dest = malloc(__n * 2);
              if (__dest == (Node **)0x0) {
LAB_0101e824:
                    /* WARNING: Subroutine does not return */
                abort();
              }
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg21(x21): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg21(x21): 0; DW_OP_lit3;
                       DW_OP_shra; DW_OP_stack_value] */
              memmove(__dest,__ptr,__n);
              (this->Names).First = __dest;
            }
            else {
                    /* Unresolved local var: Node * Arg@[???]
                       Unresolved local var: size_t S@[???] */
              __dest = realloc(__ptr,__n * 2);
              (this->Names).First = __dest;
              if (__dest == (Node **)0x0) goto LAB_0101e824;
            }
            ppNVar14 = (Node **)((long)__dest + __n);
            (this->Names).Cap = __dest + ((long)__n >> 2);
          }
          pbVar9 = (byte *)this->First;
          pbVar13 = (byte *)this->Last;
          *ppNVar14 = pNVar3;
          (this->Names).Last = ppNVar14 + 1;
        }
        this->First = (char *)(pbVar9 + 1);
        NVar16 = popTrailingNodeArray(this,(long)ppNVar2 - (long)ppNVar1 >> 3);
        pBVar15 = (this->ASTAllocator).Alloc.BlockList;
        sVar10 = pBVar15->Current;
        pBVar4 = pBVar15;
        if (sVar10 - 0xfd0 < 0xfffffffffffff00f || sVar10 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
          pBVar4 = malloc(0x1000);
          if (pBVar4 == (BlockMeta *)0x0) {
LAB_0101e828:
                    /* WARNING: Subroutine does not return */
            std::terminate();
          }
          sVar10 = 0;
          pBVar4->Next = pBVar15;
          pBVar4->Current = 0;
          (this->ASTAllocator).Alloc.BlockList = pBVar4;
        }
        lVar7 = (long)&pBVar4->Next + sVar10;
        ppuVar11 = &PTR_hasRHSComponentSlow_0104b1a0;
        pBVar4->Current = sVar10 + 0x20;
        uVar12 = 0x29;
LAB_0101e7d0:
        ((Node *)(lVar7 + 0x10))->_vptr_Node = (_func_int **)ppuVar11;
        *(undefined1 *)(lVar7 + 0x18) = uVar12;
        *(NodeArray *)(lVar7 + 0x20) = NVar16;
        *(ushort *)(lVar7 + 0x19) = *(ushort *)(lVar7 + 0x19) & 0xf000 | 0x540;
        return (Node *)(lVar7 + 0x10);
      }
      if (uVar8 == 1) {
        if (((ulong)((long)pbVar13 - (long)pbVar9) < 2) || (pbVar9[1] != 0x5a)) {
          pNVar3 = parseExprPrimary(this);
          return pNVar3;
        }
                    /* Unresolved local var: Node * Arg@[???] */
        this->First = (char *)(pbVar9 + 2);
        pNVar3 = parseEncoding(this,in_w1);
                    /* Unresolved local var: Node * Arg@[???] */
joined_r0x0101e5b8:
        if (pNVar3 != (Node *)0x0) {
          pcVar5 = this->First;
          if ((pcVar5 == this->Last) || (*pcVar5 != 'E')) {
            pNVar3 = (Node *)0x0;
          }
          else {
            this->First = pcVar5 + 1;
          }
        }
        return pNVar3;
      }
    }
    else if (uVar8 == 5) {
                    /* Unresolved local var: Node * Param@[???]
                       Unresolved local var: Node * Arg@[???] */
      if (*pbVar9 == 0x54) {
        if ((ulong)((long)pbVar13 - (long)pbVar9) < 2) {
          uVar8 = 0;
        }
        else {
          uVar8 = (uint)pbVar9[1];
        }
                    /* Unresolved local var: char __value_buffer@[DW_OP_reg1(x1)] */
        pcVar5 = memchr("yptnk",uVar8,5);
        if ((pcVar5 != (char *)0x0) && (pcVar5 != "")) {
          pNVar3 = parseTemplateParamDecl(this,(TemplateParamList *)0x0);
          if (pNVar3 == (Node *)0x0) {
            return (Node *)0x0;
          }
          pNVar6 = parseTemplateArg(this);
          if (pNVar6 == (Node *)0x0) {
            return (Node *)0x0;
          }
          pBVar15 = (this->ASTAllocator).Alloc.BlockList;
          NVar16.NumElements = (size_t)pNVar6;
          NVar16.Elements = (Node **)pNVar3;
          sVar10 = pBVar15->Current;
          pBVar4 = pBVar15;
          if (sVar10 - 0xfd0 < 0xfffffffffffff00f || sVar10 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
            pBVar4 = malloc(0x1000);
            if (pBVar4 == (BlockMeta *)0x0) goto LAB_0101e828;
            sVar10 = 0;
            pBVar4->Next = pBVar15;
            pBVar4->Current = 0;
            (this->ASTAllocator).Alloc.BlockList = pBVar4;
          }
          lVar7 = (long)&pBVar4->Next + sVar10;
          ppuVar11 = &PTR_hasRHSComponentSlow_0104b218;
          pBVar4->Current = sVar10 + 0x20;
          uVar12 = 0x22;
          goto LAB_0101e7d0;
        }
      }
    }
    else if (uVar8 == 7) {
      this->First = (char *)(pbVar9 + 1);
      pNVar3 = parseExpr(this);
      goto joined_r0x0101e5b8;
    }
  }
  pNVar3 = parseType(this);
  return pNVar3;
}

