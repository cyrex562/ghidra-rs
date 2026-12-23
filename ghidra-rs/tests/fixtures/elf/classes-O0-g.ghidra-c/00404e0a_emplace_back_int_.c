
/* WARNING: Removing unreachable block (ram,0x00404ea6) */
/* DWARF original prototype: reference emplace_back<int>(vector<int,_std::allocator<int>_> * this)
    */

reference __thiscall
std::vector<int,_std::allocator<int>_>::emplace_back<int>(vector<int,_std::allocator<int>_> *this)

{
  undefined4 *puVar1;
  reference pvVar2;
  undefined4 *in_RSI;
  vector<int,_std::allocator<int>_> *this_local;
  
  if (*(long *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x8 ==
      *(long *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x10) {
    _M_realloc_append<int>(this);
  }
  else {
    puVar1 = operator_new(4,*(void **)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl
                                       .field_0x8);
    *puVar1 = *in_RSI;
    *(long *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x8 =
         *(long *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x8 + 4;
  }
  pvVar2 = back(this);
  return pvVar2;
}

