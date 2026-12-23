
/* DWARF original prototype: void ~vector(vector<int,_std::allocator<int>_> * this) */

void __thiscall
std::vector<int,_std::allocator<int>_>::~vector(vector<int,_std::allocator<int>_> *this)

{
  vector<int,_std::allocator<int>_> *this_local;
  
  _Vector_base<int,_std::allocator<int>_>::_M_get_Tp_allocator
            (&this->super__Vector_base<int,_std::allocator<int>_>);
  _Destroy<int*>(*(int **)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl,
                 *(int **)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x8);
  _Vector_base<int,_std::allocator<int>_>::~_Vector_base
            (&this->super__Vector_base<int,_std::allocator<int>_>);
  return;
}

