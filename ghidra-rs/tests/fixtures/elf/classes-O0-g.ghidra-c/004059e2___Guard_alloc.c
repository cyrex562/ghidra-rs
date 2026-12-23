
/* DWARF original prototype: void ~_Guard_alloc(_Guard_alloc * this) */

void __thiscall
std::vector<int,_std::allocator<int>_>::_Guard_alloc::~_Guard_alloc(_Guard_alloc *this)

{
  _Guard_alloc *this_local;
  
  if (this->_M_storage != (pointer)0x0) {
    _Vector_base<int,_std::allocator<int>_>::_M_deallocate
              (this->_M_vect,this->_M_storage,this->_M_len);
  }
  return;
}

