
/* DWARF original prototype: NodeArray
   popTrailingNodeArray(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, size_t FromPosition) */

NodeArray * __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::popTrailingNodeArray
          (NodeArray *__return_storage_ptr__,
          AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *this,size_t FromPosition)

{
  BlockMeta *pBVar1;
  NodeArray *pNVar2;
  size_t sVar3;
  BlockMeta *pBVar4;
  BlockMeta **ppBVar5;
  uint uVar6;
  usize len;
  Node **src;
  
  ppBVar5 = &(this->ASTAllocator).Alloc.BlockList;
                    /* Unresolved local var: NodeArray res@[???] */
                    /* Unresolved local var: size_t sz@[???]
                       Unresolved local var: void * mem@[???]
                       Unresolved local var: Node * * data@[???] */
  pBVar4 = *ppBVar5;
  src = (this->Names).First + FromPosition;
  sVar3 = pBVar4->Current;
  len = (int)(this->Names).Last - (int)src;
  uVar6 = len + 0xf & 0xfffffff0;
  if (0xff7 < uVar6 + sVar3) {
    if (0xff8 < uVar6) {
                    /* Unresolved local var: BlockMeta * NewMeta@[???] */
      pBVar1 = malloc(uVar6 | 8);
      if (pBVar1 == (BlockMeta *)0x0) goto LAB_0002924c;
      pBVar1->Next = pBVar4->Next;
      pBVar1->Current = 0;
      pBVar4->Next = pBVar1;
      goto LAB_00029218;
    }
                    /* Unresolved local var: char * NewMeta@[???] */
    pBVar1 = malloc(0x1000);
    if (pBVar1 == (BlockMeta *)0x0) {
LAB_0002924c:
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    sVar3 = 0;
    pBVar1->Next = pBVar4;
    pBVar1->Current = 0;
    *ppBVar5 = pBVar1;
    pBVar4 = pBVar1;
  }
  pBVar4->Current = sVar3 + uVar6;
  pBVar1 = (BlockMeta *)((int)&pBVar4->Next + sVar3);
LAB_00029218:
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[DW_OP_reg10(r10); DW_OP_piece: 4]
                       Unresolved local var: size_t __n@[DW_OP_breg7(r7): 0; DW_OP_lit2; DW_OP_shra;
                       DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg7(r7): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
  memmoveFast((____u8)(pBVar1 + 1),(____u8)src,len);
  pNVar2 = (NodeArray *)((this->Names).First + FromPosition);
  __return_storage_ptr__->Elements = (Node **)(pBVar1 + 1);
  __return_storage_ptr__->NumElements = (int)len >> 2;
  (this->Names).Last = (Node **)pNVar2;
  return pNVar2;
}

