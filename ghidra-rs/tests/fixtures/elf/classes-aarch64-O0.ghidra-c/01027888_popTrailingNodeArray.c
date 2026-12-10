
/* DWARF original prototype: NodeArray
   popTrailingNodeArray(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, size_t FromPosition) */

NodeArray __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::popTrailingNodeArray
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this,size_t FromPosition)

{
  Node **__src;
  BlockMeta *pBVar1;
  BlockMeta *pBVar2;
  size_t sVar3;
  size_t __n;
  BlockMeta *pBVar4;
  ulong uVar5;
  NodeArray NVar6;
  
                    /* Unresolved local var: NodeArray res@[???] */
                    /* Unresolved local var: size_t sz@[???]
                       Unresolved local var: void * mem@[???]
                       Unresolved local var: Node * * data@[???] */
  pBVar4 = (this->ASTAllocator).Alloc.BlockList;
  __src = (this->Names).First + FromPosition;
  sVar3 = pBVar4->Current;
  __n = (long)(this->Names).Last - (long)__src;
  uVar5 = (ulong)((int)__n + 0xf) & 0xfffffff0;
  pBVar2 = pBVar4;
  if (0xfef < uVar5 + sVar3) {
    if (0xff0 < uVar5) {
                    /* Unresolved local var: BlockMeta * NewMeta@[???] */
      pBVar1 = malloc(uVar5 + 0x10);
      if (pBVar1 == (BlockMeta *)0x0) {
LAB_0102795c:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      pBVar1->Next = pBVar4->Next;
      pBVar1->Current = 0;
      pBVar4->Next = pBVar1;
      goto LAB_01027920;
    }
                    /* Unresolved local var: char * NewMeta@[???] */
    pBVar2 = malloc(0x1000);
    if (pBVar2 == (BlockMeta *)0x0) goto LAB_0102795c;
    sVar3 = 0;
    pBVar2->Next = pBVar4;
    pBVar2->Current = 0;
    (this->ASTAllocator).Alloc.BlockList = pBVar2;
  }
  pBVar1 = (BlockMeta *)((long)&pBVar2->Next + sVar3);
  pBVar2->Current = sVar3 + uVar5;
LAB_01027920:
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[???]
                       Unresolved local var: size_t __count@[???] */
  memmove(pBVar1 + 1,__src,__n);
  (this->Names).Last = (this->Names).First + FromPosition;
  NVar6.NumElements = (long)__n >> 3;
  NVar6.Elements = (Node **)(pBVar1 + 1);
  return NVar6;
}

