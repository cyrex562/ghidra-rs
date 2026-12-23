
/* DWARF original prototype: void _Guard_alloc(_Guard_alloc * this, pointer __s, size_type __l,
   _Base * __vect) */

void __thiscall
std::vector<int,_std::allocator<int>_>::_Guard_alloc::_Guard_alloc
          (_Guard_alloc *this,pointer __s,size_type __l,_Base *__vect)

{
  _Base *__vect_local;
  size_type __l_local;
  pointer __s_local;
  _Guard_alloc *this_local;
  
  this->_M_storage = __s;
  this->_M_len = __l;
  this->_M_vect = __vect;
  return;
}

