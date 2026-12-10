
/* DWARF original name: make<(anonymous namespace)::itanium_demangle::EnableIfAttr, (anonymous
   namespace)::itanium_demangle::NodeArray>
   DWARF original prototype: Node *
   make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, NodeArray * args) */

Node * __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this,NodeArray *args)

{
  ushort uVar1;
  BlockMeta *pBVar2;
  Node *pNVar3;
  size_t sVar4;
  BlockMeta *pBVar5;
  Node **ppNVar6;
  size_t sVar7;
  
  pBVar5 = (this->ASTAllocator).Alloc.BlockList;
  sVar4 = pBVar5->Current;
  pBVar2 = pBVar5;
  if (sVar4 - 0xfd0 < 0xfffffffffffff00f || sVar4 == 0xffffffffffffffdf) {
                    /* Unresolved local var: char * NewMeta@[???] */
    pBVar2 = malloc(0x1000);
    if (pBVar2 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    sVar4 = 0;
    pBVar2->Next = pBVar5;
    pBVar2->Current = 0;
    (this->ASTAllocator).Alloc.BlockList = pBVar2;
  }
  pBVar2->Current = sVar4 + 0x20;
  pNVar3 = (Node *)((long)&pBVar2[1].Next + sVar4);
  pNVar3->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_0104b290;
  uVar1 = *(ushort *)((long)&pBVar2[1].Current + sVar4 + 1);
  *(undefined1 *)((long)&pBVar2[1].Current + sVar4) = 10;
  sVar7 = args->NumElements;
  ppNVar6 = args->Elements;
  *(ushort *)((long)&pBVar2[1].Current + sVar4 + 1) = uVar1 & 0xf000 | 0x540;
  *(size_t *)((long)&pBVar2[2].Current + sVar4) = sVar7;
  *(Node ***)((long)&pBVar2[2].Next + sVar4) = ppNVar6;
  return pNVar3;
}

