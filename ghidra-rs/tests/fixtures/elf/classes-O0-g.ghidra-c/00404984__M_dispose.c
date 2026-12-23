
/* DWARF original prototype: void
   _M_dispose(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_dispose
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  bool bVar1;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  bVar1 = _M_is_local(this);
  if (!bVar1) {
    _M_destroy(this,(this->field_2)._M_allocated_capacity);
  }
  return;
}

