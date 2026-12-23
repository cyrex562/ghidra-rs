
/* DWARF original prototype: string_view
   parseNumber(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, bool AllowNegative) */

string_view * __thiscall
anon_unknown.dwarf_cf16::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseNumber(string_view *__return_storage_ptr__,
             AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             *this,bool AllowNegative)

{
  char *pcVar1;
  char *pcVar2;
  string_view *in_ECX;
  size_type sVar3;
  int *in_EDX;
  char *pcVar4;
  char *pcVar5;
  
                    /* Unresolved local var: char * Tmp@[???] */
  pcVar1 = (char *)*in_EDX;
  pcVar2 = (char *)in_EDX[1];
  pcVar5 = pcVar1;
  if (((pcVar1 != pcVar2 & (byte)__return_storage_ptr__) == 1) && (*pcVar1 == 'n')) {
    pcVar5 = pcVar1 + 1;
    *in_EDX = (int)pcVar5;
  }
  if (pcVar2 == pcVar5) {
    pcVar4 = (char *)0x0;
    sVar3 = 0;
  }
  else {
    sVar3 = 0;
    pcVar4 = (char *)0x0;
    if ((int)*pcVar5 - 0x30U < 10) {
      do {
        if (9 < (int)*pcVar5 - 0x30U) goto LAB_0001d564;
        pcVar5 = pcVar5 + 1;
        *in_EDX = (int)pcVar5;
      } while (pcVar5 != pcVar2);
      pcVar5 = pcVar2;
LAB_0001d564:
      sVar3 = (int)pcVar5 - (int)pcVar1;
      pcVar4 = pcVar1;
    }
  }
  in_ECX->__data_ = pcVar4;
  in_ECX->__size_ = sVar3;
  return in_ECX;
}

