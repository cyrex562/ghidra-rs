
/* DWARF original prototype: size_type max_size(vector<int,_std::allocator<int>_> * this) */

size_type __thiscall
std::vector<int,_std::allocator<int>_>::max_size(vector<int,_std::allocator<int>_> *this)

{
  _Tp_alloc_type *__a;
  size_type sVar1;
  vector<int,_std::allocator<int>_> *this_local;
  
  __a = _Vector_base<int,_std::allocator<int>_>::_M_get_Tp_allocator
                  (&this->super__Vector_base<int,_std::allocator<int>_>);
  sVar1 = _S_max_size(__a);
  return sVar1;
}

