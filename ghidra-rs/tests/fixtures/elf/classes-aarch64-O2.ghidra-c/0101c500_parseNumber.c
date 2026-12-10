
/* DWARF original prototype: string_view
   parseNumber(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, bool AllowNegative) */

string_view __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::parseNumber(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              *this,bool AllowNegative)

{
  byte *pbVar1;
  byte *pbVar2;
  string_view sVar3;
  
                    /* Unresolved local var: char * Tmp@[???] */
  sVar3.__data_ = (byte *)this->First;
  pbVar2 = (byte *)this->Last;
  pbVar1 = sVar3.__data_;
  if (((AllowNegative) && (sVar3.__data_ != pbVar2)) && (*sVar3.__data_ == 0x6e)) {
    pbVar1 = sVar3.__data_ + 1;
    this->First = (char *)pbVar1;
  }
  if ((pbVar2 == pbVar1) || (9 < *pbVar1 - 0x30)) {
    return (string_view)ZEXT816(0);
  }
  do {
    if (9 < *pbVar1 - 0x30) goto LAB_0101c56c;
    pbVar1 = pbVar1 + 1;
    this->First = (char *)pbVar1;
  } while (pbVar1 != pbVar2);
  pbVar1 = pbVar2;
LAB_0101c56c:
  sVar3.__size_ = (long)pbVar1 - (long)sVar3.__data_;
  return sVar3;
}

