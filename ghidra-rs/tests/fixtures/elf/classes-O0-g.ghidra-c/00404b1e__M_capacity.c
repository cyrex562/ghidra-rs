
/* DWARF original prototype: void
   _M_capacity(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, size_type
   __capacity) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_capacity
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,
          size_type __capacity)

{
  size_type __capacity_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  (this->field_2)._M_allocated_capacity = __capacity;
  return;
}

