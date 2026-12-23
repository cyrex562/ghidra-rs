
/* DWARF original prototype: pointer
   _M_data(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

pointer __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_data
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  return (this->_M_dataplus)._M_p;
}

