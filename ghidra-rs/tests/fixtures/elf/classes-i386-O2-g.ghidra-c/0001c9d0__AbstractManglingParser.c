
/* DWARF original prototype: void
   ~AbstractManglingParser(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

void __thiscall
anon_unknown.dwarf_cf16::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::~AbstractManglingParser
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this)

{
  undefined4 *puVar1;
  undefined4 *__ptr;
  int in_ECX;
  
  puVar1 = *(undefined4 **)(in_ECX + 0x1198);
  while (__ptr = puVar1, __ptr != (undefined4 *)0x0) {
                    /* Unresolved local var: BlockMeta * Tmp@[DW_OP_reg0(EAX)] */
    puVar1 = (undefined4 *)*__ptr;
    *(undefined4 **)(in_ECX + 0x1198) = puVar1;
    if (__ptr != (undefined4 *)(in_ECX + 0x198)) {
      free(__ptr);
      puVar1 = *(undefined4 **)(in_ECX + 0x1198);
    }
  }
  *(undefined4 *)(in_ECX + 0x198) = 0;
  *(undefined4 *)(in_ECX + 0x19c) = 0;
  *(undefined4 **)(in_ECX + 0x1198) = (undefined4 *)(in_ECX + 0x198);
  if (*(void **)(in_ECX + 0x168) != (void *)(in_ECX + 0x174)) {
    free(*(void **)(in_ECX + 0x168));
  }
  if (*(void **)(in_ECX + 0x14c) != (void *)(in_ECX + 0x158)) {
    free(*(void **)(in_ECX + 0x14c));
  }
  if (*(void **)(in_ECX + 0x120) != (void *)(in_ECX + 300)) {
    free(*(void **)(in_ECX + 0x120));
  }
  if (*(void **)(in_ECX + 0x94) != (void *)(in_ECX + 0xa0)) {
    free(*(void **)(in_ECX + 0x94));
  }
  if (*(void **)(in_ECX + 8) != (void *)(in_ECX + 0x14)) {
    free(*(void **)(in_ECX + 8));
  }
  return;
}

