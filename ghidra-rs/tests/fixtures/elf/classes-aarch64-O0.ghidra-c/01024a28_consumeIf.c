
/* DWARF original prototype: bool
   consumeIf(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, string_view S) */

bool __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::consumeIf(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *this,string_view S)

{
  char *__s1;
  bool bVar1;
  int iVar2;
  size_t __n;
  
  __n = S.__size_;
  __s1 = this->First;
                    /* Unresolved local var: size_type __rlen@[???] */
  if (((ulong)((long)this->Last - (long)__s1) < __n) ||
     (iVar2 = bcmp(__s1,S.__data_,__n), iVar2 != 0)) {
    bVar1 = false;
  }
  else {
    bVar1 = true;
    this->First = __s1 + __n;
  }
  return bVar1;
}

