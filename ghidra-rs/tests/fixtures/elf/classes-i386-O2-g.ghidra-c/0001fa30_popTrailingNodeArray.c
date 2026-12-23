
/* DWARF original prototype: NodeArray
   popTrailingNodeArray(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, size_t FromPosition) */

NodeArray * __thiscall
anon_unknown.dwarf_cf16::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::popTrailingNodeArray
          (NodeArray *__return_storage_ptr__,
          AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *this,size_t FromPosition)

{
  int *piVar1;
  undefined4 *puVar2;
  int *piVar3;
  NodeArray *in_ECX;
  void *__src;
  int iVar4;
  int in_EDX;
  uint uVar5;
  Node **__dest;
  size_t __n;
  
                    /* Unresolved local var: NodeArray res@[???] */
  __src = (void *)(*(int *)(in_EDX + 8) + (int)__return_storage_ptr__ * 4);
                    /* Unresolved local var: size_t sz@[???]
                       Unresolved local var: void * mem@[???]
                       Unresolved local var: Node * * data@[???] */
  __n = *(int *)(in_EDX + 0xc) - (int)__src;
  uVar5 = __n + 0xf & 0xfffffff0;
  piVar1 = *(int **)(in_EDX + 0x1198);
  iVar4 = piVar1[1];
  piVar3 = piVar1;
  if (0xff7 < uVar5 + iVar4) {
    if (0xff8 < uVar5) {
                    /* Unresolved local var: BlockMeta * NewMeta@[???] */
      puVar2 = malloc(uVar5 | 8);
      if (puVar2 == (undefined4 *)0x0) {
LAB_0001fb0f:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *puVar2 = *piVar1;
      puVar2[1] = 0;
      *piVar1 = (int)puVar2;
      __dest = (Node **)(puVar2 + 2);
      goto LAB_0001fadd;
    }
                    /* Unresolved local var: char * NewMeta@[???] */
    piVar3 = malloc(0x1000);
    if (piVar3 == (int *)0x0) goto LAB_0001fb0f;
    *piVar3 = (int)piVar1;
    piVar3[1] = 0;
    *(int **)(in_EDX + 0x1198) = piVar3;
    iVar4 = 0;
  }
  piVar3[1] = uVar5 + iVar4;
  __dest = (Node **)((int)piVar3 + iVar4 + 8);
LAB_0001fadd:
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???] */
  memmove(__dest,__src,__n);
  in_ECX->Elements = __dest;
  in_ECX->NumElements = (int)__n >> 2;
  *(int *)(in_EDX + 0xc) = (int)__return_storage_ptr__ * 4 + *(int *)(in_EDX + 8);
  return in_ECX;
}

