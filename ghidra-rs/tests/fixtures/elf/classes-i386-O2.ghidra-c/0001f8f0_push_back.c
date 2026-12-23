
/* DWARF original prototype: void
   push_back(PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U> * this, Node * *
   Elem) */

void __thiscall
anon_unknown.dwarf_332d::itanium_demangle::
PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U>::push_back
          (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U> *this,Node **Elem)

{
  undefined4 *__src;
  undefined4 uVar1;
  void *__dest;
  undefined4 *in_ECX;
  undefined4 *in_EDX;
  size_t __n;
  undefined4 *puVar2;
  
  puVar2 = (undefined4 *)in_ECX[1];
  if (puVar2 == (undefined4 *)in_ECX[2]) {
    __src = (undefined4 *)*in_ECX;
    __n = (int)puVar2 - (int)__src;
                    /* Unresolved local var: size_t S@[???] */
    if (__src == in_ECX + 3) {
                    /* Unresolved local var: Node * * Tmp@[???] */
      __dest = malloc(__n * 2);
      if (__dest == (void *)0x0) goto LAB_0001f982;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __result@[???]
                       Unresolved local var: size_t __n@[DW_OP_breg6(ESI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value]
                       Unresolved local var: size_t __count@[DW_OP_breg6(ESI): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
      memmove(__dest,__src,__n);
      *in_ECX = __dest;
    }
    else {
      __dest = realloc(__src,__n * 2);
      *in_ECX = __dest;
      if (__dest == (void *)0x0) {
LAB_0001f982:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
    puVar2 = (undefined4 *)((int)__dest + __n);
    in_ECX[2] = (void *)((int)__dest + ((int)__n >> 1) * 4);
  }
  uVar1 = *in_EDX;
  in_ECX[1] = puVar2 + 1;
  *puVar2 = uVar1;
  return;
}

