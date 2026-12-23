
/* DWARF original prototype: void ~_Vector_base(_Vector_base<int,_std::allocator<int>_> * this) */

void __thiscall
std::_Vector_base<int,_std::allocator<int>_>::~_Vector_base
          (_Vector_base<int,_std::allocator<int>_> *this)

{
  _Vector_base<int,_std::allocator<int>_> *this_local;
  
  _M_deallocate(this,*(pointer *)&this->_M_impl,
                *(long *)&(this->_M_impl).field_0x10 - *(long *)&this->_M_impl >> 2);
  _Vector_impl::~_Vector_impl(&this->_M_impl);
  return;
}

