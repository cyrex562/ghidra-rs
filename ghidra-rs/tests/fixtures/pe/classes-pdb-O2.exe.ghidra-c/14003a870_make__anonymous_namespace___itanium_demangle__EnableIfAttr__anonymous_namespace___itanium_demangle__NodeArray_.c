
Node * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::
make<_anonymous_namespace_::itanium_demangle::EnableIfAttr,_anonymous_namespace_::itanium_demangle::NodeArray>
          (AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
           *this,NodeArray *param_1)

{
  undefined8 *puVar1;
  BlockMeta *pBVar2;
  Node **ppNVar3;
  ulong64 uVar4;
  BlockMeta *pBVar5;
  ulong64 uVar6;
  
  pBVar2 = (this->ASTAllocator).Alloc.BlockList;
  uVar6 = pBVar2->Current;
  pBVar5 = pBVar2;
  if (uVar6 - 0xfd0 < 0xfffffffffffff010) {
    pBVar5 = malloc(0x1000);
    if (pBVar5 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    pBVar5->Next = pBVar2;
    pBVar5->Current = 0;
    (this->ASTAllocator).Alloc.BlockList = pBVar5;
    uVar6 = 0;
  }
  pBVar5->Current = uVar6 + 0x20;
  ppNVar3 = param_1->Elements;
  uVar4 = param_1->NumElements;
  *(undefined2 *)((longlong)&pBVar5[1].Current + uVar6) = 0x400a;
  *(byte *)((longlong)&pBVar5[1].Current + uVar6 + 2) =
       *(byte *)((longlong)&pBVar5[1].Current + uVar6 + 2) & 0xf0 | 5;
  *(undefined ***)((longlong)&pBVar5[1].Next + uVar6) = &PTR_hasRHSComponentSlow_140064360;
  puVar1 = (undefined8 *)((longlong)&pBVar5[2].Next + uVar6);
  *puVar1 = ppNVar3;
  puVar1[1] = uVar4;
  return (Node *)((longlong)&pBVar5[1].Next + uVar6);
}

