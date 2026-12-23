
/* DWARF original prototype: size_type
   size(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

size_type __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::size
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  size_type sVar1;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  size_type __sz;
  
  sVar1 = this->_M_string_length;
  max_size(this);
  return sVar1;
}

