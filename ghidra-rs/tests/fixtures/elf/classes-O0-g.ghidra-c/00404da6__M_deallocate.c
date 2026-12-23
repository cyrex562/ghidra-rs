
/* DWARF original prototype: void _M_deallocate(_Vector_base<int,_std::allocator<int>_> * this,
   pointer __p, size_t __n) */

void __thiscall
std::_Vector_base<int,_std::allocator<int>_>::_M_deallocate
          (_Vector_base<int,_std::allocator<int>_> *this,pointer __p,size_t __n)

{
  size_t __n_local;
  pointer __p_local;
  _Vector_base<int,_std::allocator<int>_> *this_local;
  
  if (__p != (pointer)0x0) {
    __new_allocator<int>::deallocate((__new_allocator<int> *)this,__p,__n);
  }
  return;
}

