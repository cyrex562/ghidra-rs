
/* DWARF original name: make<(anonymous namespace)::itanium_demangle::SpecialName, const char
   (&)[34], (anonymous namespace)::itanium_demangle::Node *&>
   DWARF original prototype: Node *
   make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, char[34] * args, Node * * args) */

Node * __thiscall
anon_unknown.dwarf_332d::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this,char (*args) [34],Node **args_1)

{
  int *piVar1;
  char *pcVar2;
  int *piVar3;
  size_t sVar4;
  int in_ECX;
  char *in_EDX;
  int iVar5;
  
  piVar1 = *(int **)(in_ECX + 0x1198);
  iVar5 = piVar1[1];
  piVar3 = piVar1;
  if (iVar5 - 0xfd8U < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
    piVar3 = malloc(0x1000);
    if (piVar3 == (int *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    *piVar3 = (int)piVar1;
    piVar3[1] = 0;
    *(int **)(in_ECX + 0x1198) = piVar3;
    iVar5 = 0;
  }
  piVar3[1] = iVar5 + 0x20;
  sVar4 = strlen(in_EDX);
  pcVar2 = this->First;
  *(undefined1 *)((int)piVar3 + iVar5 + 0xc) = 0x15;
  *(ushort *)((int)piVar3 + iVar5 + 0xd) = *(ushort *)((int)piVar3 + iVar5 + 0xd) & 0xf000 | 0x540;
  *(undefined ***)((int)piVar3 + iVar5 + 8) = &PTR_hasRHSComponentSlow_0003c7b4;
  *(char **)((int)piVar3 + iVar5 + 0x10) = in_EDX;
  *(size_t *)((int)piVar3 + iVar5 + 0x14) = sVar4;
  *(char **)((int)piVar3 + iVar5 + 0x18) = pcVar2;
  return (Node *)((int)piVar3 + iVar5 + 8);
}

