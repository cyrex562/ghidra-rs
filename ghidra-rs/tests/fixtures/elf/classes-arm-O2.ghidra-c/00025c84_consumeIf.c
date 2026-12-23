
/* DWARF original prototype: bool
   consumeIf(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this, string_view S) */

bool __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::consumeIf(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            *this,string_view S)

{
  c_int cVar1;
  usize n;
  u8 *vl;
  bool bVar2;
  
  n = S.__size_;
  vl = (u8 *)this->First;
  bVar2 = false;
  if (n <= (uint)((int)this->Last - (int)vl)) {
                    /* Unresolved local var: size_type __rlen@[???] */
    cVar1 = bcmp(vl,S.__data_,n);
    bVar2 = cVar1 == 0;
    if (bVar2) {
      this->First = (char *)(vl + n);
    }
  }
  return bVar2;
}

