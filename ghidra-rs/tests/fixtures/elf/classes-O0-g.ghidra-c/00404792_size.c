
/* DWARF original prototype: size_type size(vector<int,_std::allocator<int>_> * this) */

size_type __thiscall
std::vector<int,_std::allocator<int>_>::size(vector<int,_std::allocator<int>_> *this)

{
  vector<int,_std::allocator<int>_> *this_local;
  ptrdiff_t __dif;
  
  return *(long *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl.field_0x8 -
         *(long *)&(this->super__Vector_base<int,_std::allocator<int>_>)._M_impl >> 2;
}

