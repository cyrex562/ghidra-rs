
/* DWARF original prototype: size_type
   capacity(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

size_type __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::capacity
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  bool bVar1;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  size_t __sz;
  
  bVar1 = _M_is_local(this);
  if (bVar1) {
    __sz = 0xf;
  }
  else {
    __sz = (this->field_2)._M_allocated_capacity;
  }
  if (0xe < __sz) {
    max_size(this);
  }
  return __sz;
}

