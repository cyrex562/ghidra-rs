
/* DWARF original name: make<(anonymous namespace)::itanium_demangle::EnableIfAttr, (anonymous
   namespace)::itanium_demangle::NodeArray>
   DWARF original prototype: Node *
   make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, NodeArray * args) */

Node * __thiscall
anon_unknown.dwarf_cf16::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,_(anonymous_namespace)::itanium_demangle::NodeArray>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this,NodeArray *args)

{
  int *piVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  int *piVar4;
  int in_ECX;
  int iVar5;
  undefined4 *in_EDX;
  
  piVar1 = *(int **)(in_ECX + 0x1198);
  iVar5 = piVar1[1];
  piVar4 = piVar1;
  if (iVar5 - 0xfe8U < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
    piVar4 = malloc(0x1000);
    if (piVar4 == (int *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    *piVar4 = (int)piVar1;
    piVar4[1] = 0;
    *(int **)(in_ECX + 0x1198) = piVar4;
    iVar5 = 0;
  }
  piVar4[1] = iVar5 + 0x10;
  uVar2 = *in_EDX;
  uVar3 = in_EDX[1];
  *(undefined1 *)((int)piVar4 + iVar5 + 0xc) = 10;
  *(ushort *)((int)piVar4 + iVar5 + 0xd) = *(ushort *)((int)piVar4 + iVar5 + 0xd) & 0xf000 | 0x540;
  *(undefined ***)((int)piVar4 + iVar5 + 8) = &PTR_hasRHSComponentSlow_0003d968;
  *(undefined4 *)((int)piVar4 + iVar5 + 0x14) = uVar3;
  *(undefined4 *)((int)piVar4 + iVar5 + 0x10) = uVar2;
  return (Node *)((int)piVar4 + iVar5 + 8);
}

