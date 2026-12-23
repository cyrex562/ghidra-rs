
/* DWARF original prototype: pointer _M_allocate(_Vector_base<int,_std::allocator<int>_> * this,
   size_t __n) */

pointer __thiscall
std::_Vector_base<int,_std::allocator<int>_>::_M_allocate
          (_Vector_base<int,_std::allocator<int>_> *this,size_t __n)

{
  pointer piVar1;
  size_t __n_local;
  _Vector_base<int,_std::allocator<int>_> *this_local;
  
  if (__n == 0) {
    piVar1 = (pointer)0x0;
  }
  else {
    piVar1 = __new_allocator<int>::allocate((__new_allocator<int> *)this,__n,(void *)0x0);
  }
  return piVar1;
}

