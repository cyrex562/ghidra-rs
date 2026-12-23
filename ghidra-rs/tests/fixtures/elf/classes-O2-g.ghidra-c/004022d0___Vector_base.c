
/* DWARF original prototype: void ~_Vector_base(_Vector_base<int,_std::allocator<int>_> * this) */

void __thiscall
std::_Vector_base<int,_std::allocator<int>_>::~_Vector_base
          (_Vector_base<int,_std::allocator<int>_> *this)

{
  void *pvVar1;
  
  pvVar1 = *(void **)&this->_M_impl;
  if (pvVar1 == (void *)0x0) {
    return;
  }
  operator_delete(pvVar1,*(long *)&(this->_M_impl).field_0x10 - (long)pvVar1);
  return;
}

