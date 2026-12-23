
/* DWARF original name: make<(anonymous namespace)::itanium_demangle::EnableIfAttr, (anonymous
   namespace)::itanium_demangle::NodeArray>
   DWARF original prototype: Node *
   make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, NodeArray * args) */

Node * __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this,NodeArray *args)

{
  ushort uVar1;
  BlockMeta *pBVar2;
  Node *pNVar3;
  Node **ppNVar4;
  size_t sVar5;
  BlockMeta **ppBVar6;
  BlockMeta *pBVar7;
  size_t sVar8;
  
  ppBVar6 = &(this->ASTAllocator).Alloc.BlockList;
  pBVar7 = *ppBVar6;
  sVar8 = pBVar7->Current;
  if (sVar8 - 0xfe8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
    pBVar2 = malloc(0x1000);
    if (pBVar2 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    sVar8 = 0;
    *ppBVar6 = pBVar2;
    pBVar2->Next = pBVar7;
    pBVar2->Current = 0;
    pBVar7 = pBVar2;
  }
  pBVar7->Current = sVar8 + 0x10;
  ppNVar4 = args->Elements;
  sVar5 = args->NumElements;
  pNVar3 = (Node *)((int)&pBVar7[1].Next + sVar8);
  pNVar3->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_00055528;
  uVar1 = *(ushort *)((int)&pBVar7[1].Current + sVar8 + 1);
  *(undefined1 *)((int)&pBVar7[1].Current + sVar8) = 10;
  *(Node ***)((int)&pBVar7[2].Next + sVar8) = ppNVar4;
  *(size_t *)((int)&pBVar7[2].Current + sVar8) = sVar5;
  *(ushort *)((int)&pBVar7[1].Current + sVar8 + 1) = uVar1 & 0xf000 | 0x540;
  return pNVar3;
}

