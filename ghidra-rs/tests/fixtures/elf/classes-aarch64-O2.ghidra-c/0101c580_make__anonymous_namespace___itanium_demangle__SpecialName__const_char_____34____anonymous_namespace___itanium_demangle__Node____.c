
/* DWARF original name: make<(anonymous namespace)::itanium_demangle::SpecialName, const char
   (&)[34], (anonymous namespace)::itanium_demangle::Node *&>
   DWARF original prototype: Node *
   make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, char[34] * args, Node * * args) */

Node * __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this,char (*args) [34],Node **args_1)

{
  ushort uVar1;
  BlockMeta *pBVar2;
  size_t sVar3;
  size_t sVar4;
  Node *pNVar5;
  Node *pNVar6;
  BlockMeta *pBVar7;
  
  pBVar7 = (this->ASTAllocator).Alloc.BlockList;
  sVar4 = pBVar7->Current;
  pBVar2 = pBVar7;
  if (sVar4 - 0xfc0 < 0xfffffffffffff00f || sVar4 == 0xffffffffffffffcf) {
                    /* Unresolved local var: char * NewMeta@[???] */
    pBVar2 = malloc(0x1000);
    if (pBVar2 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    sVar4 = 0;
    pBVar2->Next = pBVar7;
    pBVar2->Current = 0;
    (this->ASTAllocator).Alloc.BlockList = pBVar2;
  }
  pBVar2->Current = sVar4 + 0x30;
  sVar3 = strlen(*args);
  pNVar5 = *args_1;
  pNVar6 = (Node *)((long)&pBVar2[1].Next + sVar4);
  pNVar6->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_01048f28;
  uVar1 = *(ushort *)((long)&pBVar2[1].Current + sVar4 + 1);
  *(char (**) [34])((long)&pBVar2[2].Next + sVar4) = args;
  *(undefined1 *)((long)&pBVar2[1].Current + sVar4) = 0x15;
  *(size_t *)((long)&pBVar2[2].Current + sVar4) = sVar3;
  *(Node **)((long)&pBVar2[3].Next + sVar4) = pNVar5;
  *(ushort *)((long)&pBVar2[1].Current + sVar4 + 1) = uVar1 & 0xf000 | 0x540;
  return pNVar6;
}

