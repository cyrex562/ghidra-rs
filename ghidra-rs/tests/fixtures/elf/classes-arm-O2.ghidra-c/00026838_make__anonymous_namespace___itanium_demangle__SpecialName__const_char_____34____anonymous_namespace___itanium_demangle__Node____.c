
/* DWARF original name: make<(anonymous namespace)::itanium_demangle::SpecialName, const char
   (&)[34], (anonymous namespace)::itanium_demangle::Node *&>
   DWARF original prototype: Node *
   make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, char[34] * args, Node * * args) */

Node * __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this,char (*args) [34],Node **args_1)

{
  ushort uVar1;
  BlockMeta *pBVar2;
  usize uVar3;
  Node *pNVar4;
  BlockMeta **ppBVar5;
  Node *pNVar6;
  BlockMeta *pBVar7;
  size_t sVar8;
  
  ppBVar5 = &(this->ASTAllocator).Alloc.BlockList;
  pBVar7 = *ppBVar5;
  sVar8 = pBVar7->Current;
  if (sVar8 - 0xfd8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
    pBVar2 = malloc(0x1000);
    if (pBVar2 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    sVar8 = 0;
    *ppBVar5 = pBVar2;
    pBVar2->Next = pBVar7;
    pBVar2->Current = 0;
    pBVar7 = pBVar2;
  }
  pBVar7->Current = sVar8 + 0x20;
  uVar3 = strlen((c_char *)args);
  pNVar6 = (Node *)((int)&pBVar7[1].Next + sVar8);
  pNVar6->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_00054374;
  pNVar4 = *args_1;
  uVar1 = *(ushort *)((int)&pBVar7[1].Current + sVar8 + 1);
  *(usize *)((int)&pBVar7[2].Current + sVar8) = uVar3;
  *(undefined1 *)((int)&pBVar7[1].Current + sVar8) = 0x15;
  *(ushort *)((int)&pBVar7[1].Current + sVar8 + 1) = uVar1 & 0xf000 | 0x540;
  *(char (**) [34])((int)&pBVar7[2].Next + sVar8) = args;
  *(Node **)((int)&pBVar7[3].Next + sVar8) = pNVar4;
  return pNVar6;
}

