
/* DWARF original prototype: string_view
   parseNumber(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, bool AllowNegative) */

string_view * __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseNumber(string_view *__return_storage_ptr__,
             AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             *this,bool AllowNegative)

{
  byte *pbVar1;
  byte *pbVar2;
  byte *pbVar3;
  byte *pbVar4;
  size_type sVar5;
  
                    /* Unresolved local var: char * Tmp@[???] */
  pbVar2 = (byte *)this->First;
  pbVar3 = (byte *)this->Last;
  pbVar1 = pbVar2;
  if (((AllowNegative) && (pbVar2 != pbVar3)) && (*pbVar2 == 0x6e)) {
    pbVar1 = pbVar2 + 1;
    this->First = (char *)pbVar1;
  }
  if (pbVar3 == pbVar1) {
    __return_storage_ptr__->__data_ = (value_type *)0x0;
    __return_storage_ptr__->__size_ = 0;
    return __return_storage_ptr__;
  }
  sVar5 = 0;
  pbVar4 = (byte *)0x0;
  if (*pbVar1 - 0x30 < 10) {
    do {
      if (9 < *pbVar1 - 0x30) goto LAB_00026818;
      pbVar1 = pbVar1 + 1;
      this->First = (char *)pbVar1;
    } while (pbVar1 != pbVar3);
    pbVar1 = pbVar3;
LAB_00026818:
    sVar5 = (int)pbVar1 - (int)pbVar2;
    pbVar4 = pbVar2;
  }
  __return_storage_ptr__->__data_ = pbVar4;
  __return_storage_ptr__->__size_ = sVar5;
  return __return_storage_ptr__;
}

