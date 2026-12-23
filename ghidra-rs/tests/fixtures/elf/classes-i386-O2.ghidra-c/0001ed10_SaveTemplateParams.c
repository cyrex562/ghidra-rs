
/* DWARF original prototype: void SaveTemplateParams(SaveTemplateParams * this,
   AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * TheParser) */

void __thiscall
anon_unknown.dwarf_332d::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::SaveTemplateParams::SaveTemplateParams
          (SaveTemplateParams *this,
          AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *TheParser)

{
  int iVar1;
  void *pvVar2;
  int *in_ECX;
  void *pvVar3;
  int in_EDX;
  void *__src;
  int *local_14;
  
  *in_ECX = in_EDX;
  in_ECX[1] = (int)(in_ECX + 4);
  in_ECX[2] = (int)(in_ECX + 4);
  in_ECX[3] = (int)(in_ECX + 8);
  in_ECX[4] = 0;
  in_ECX[5] = 0;
  in_ECX[6] = 0;
  in_ECX[7] = 0;
  local_14 = in_ECX + 0xb;
  in_ECX[8] = (int)local_14;
  in_ECX[9] = (int)local_14;
  in_ECX[10] = (int)(in_ECX + 0x13);
  in_ECX[0xb] = 0;
  in_ECX[0xc] = 0;
  in_ECX[0xd] = 0;
  in_ECX[0xe] = 0;
  in_ECX[0xf] = 0;
  in_ECX[0x10] = 0;
  in_ECX[0x11] = 0;
  in_ECX[0x12] = 0;
  pvVar3 = *(void **)(in_EDX + 0x14c);
  pvVar2 = (void *)(in_EDX + 0x158);
  if (pvVar3 == pvVar2) {
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U>_**,_(anonymous_namespace)::itanium_demangle::PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U>_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[???] */
                    /* Unresolved local var: size_t __count@[???] */
    memmove(in_ECX + 4,pvVar3,*(int *)(in_EDX + 0x150) - (int)pvVar3);
    pvVar2 = *(void **)(in_EDX + 0x14c);
    in_ECX[2] = (int)in_ECX + (*(int *)(in_EDX + 0x150) - (int)pvVar2) + 0x10;
    *(void **)(in_EDX + 0x150) = pvVar2;
    local_14 = (int *)in_ECX[8];
  }
  else {
    in_ECX[1] = (int)pvVar3;
    *(undefined8 *)(in_ECX + 2) = *(undefined8 *)(in_EDX + 0x150);
    *(void **)(in_EDX + 0x14c) = pvVar2;
    *(void **)(in_EDX + 0x150) = pvVar2;
    *(int *)(in_EDX + 0x154) = in_EDX + 0x168;
  }
  __src = *(void **)(in_EDX + 0x120);
  pvVar3 = (void *)(in_EDX + 300);
  if (__src == pvVar3) {
    if (local_14 != in_ECX + 0xb) {
      free(local_14);
      local_14 = in_ECX + 0xb;
      in_ECX[8] = (int)local_14;
      in_ECX[9] = (int)local_14;
      in_ECX[10] = (int)(in_ECX + 0x13);
      __src = *(void **)(in_EDX + 0x120);
    }
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[???] */
                    /* Unresolved local var: size_t __count@[???] */
    memmove(local_14,__src,*(int *)(in_EDX + 0x124) - (int)__src);
    iVar1 = *(int *)(in_EDX + 0x120);
    in_ECX[9] = (*(int *)(in_EDX + 0x124) - iVar1) + in_ECX[8];
    *(int *)(in_EDX + 0x124) = iVar1;
    in_EDX = *in_ECX;
    pvVar3 = *(void **)(in_EDX + 0x120);
    pvVar2 = *(void **)(in_EDX + 0x14c);
  }
  else {
    in_ECX[8] = (int)__src;
    if (local_14 == in_ECX + 0xb) {
      *(undefined8 *)(in_ECX + 9) = *(undefined8 *)(in_EDX + 0x124);
      *(void **)(in_EDX + 0x120) = pvVar3;
      *(void **)(in_EDX + 0x124) = pvVar3;
      *(int *)(in_EDX + 0x128) = in_EDX + 0x14c;
    }
    else {
                    /* Unresolved local var: Node * * __t@[DW_OP_reg1(ECX)] */
      *(int **)(in_EDX + 0x120) = local_14;
                    /* Unresolved local var: Node * * __t@[???] */
      iVar1 = in_ECX[9];
      in_ECX[9] = *(int *)(in_EDX + 0x124);
      *(int *)(in_EDX + 0x124) = iVar1;
                    /* Unresolved local var: Node * * __t@[???] */
      iVar1 = in_ECX[10];
      in_ECX[10] = *(int *)(in_EDX + 0x128);
      *(int *)(in_EDX + 0x128) = iVar1;
      pvVar3 = *(void **)(in_EDX + 0x120);
      *(void **)(in_EDX + 0x124) = pvVar3;
    }
  }
  *(void **)(in_EDX + 0x150) = pvVar2;
  *(void **)(in_EDX + 0x124) = pvVar3;
  return;
}

