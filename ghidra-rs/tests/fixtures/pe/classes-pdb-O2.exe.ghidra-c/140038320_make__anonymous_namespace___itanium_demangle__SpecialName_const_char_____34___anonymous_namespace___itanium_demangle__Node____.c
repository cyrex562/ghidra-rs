
Node * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::
make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[34],_anonymous_namespace_::itanium_demangle::Node_*&>
          (AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
           *this,char (*param_1) [34],Node **param_2)

{
  BlockMeta *pBVar1;
  Node *pNVar2;
  BlockMeta *pBVar3;
  ulong64 uVar4;
  ulong64 uVar5;
  
  pBVar1 = (this->ASTAllocator).Alloc.BlockList;
  uVar5 = pBVar1->Current;
  pBVar3 = pBVar1;
  if (uVar5 - 0xfc0 < 0xfffffffffffff010) {
    pBVar3 = malloc(0x1000);
    if (pBVar3 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    pBVar3->Next = pBVar1;
    pBVar3->Current = 0;
    (this->ASTAllocator).Alloc.BlockList = pBVar3;
    uVar5 = 0;
  }
  pBVar3->Current = uVar5 + 0x30;
  uVar4 = strlen(*param_1);
  pNVar2 = *param_2;
  *(undefined2 *)((longlong)&pBVar3[1].Current + uVar5) = 0x4015;
  *(byte *)((longlong)&pBVar3[1].Current + uVar5 + 2) =
       *(byte *)((longlong)&pBVar3[1].Current + uVar5 + 2) & 0xf0 | 5;
  *(undefined ***)((longlong)&pBVar3[1].Next + uVar5) = &PTR_hasRHSComponentSlow_140060c10;
  *(char (**) [34])((longlong)&pBVar3[2].Next + uVar5) = param_1;
  *(ulong64 *)((longlong)&pBVar3[2].Current + uVar5) = uVar4;
  *(Node **)((longlong)&pBVar3[3].Next + uVar5) = pNVar2;
  return (Node *)((longlong)&pBVar3[1].Next + uVar5);
}

