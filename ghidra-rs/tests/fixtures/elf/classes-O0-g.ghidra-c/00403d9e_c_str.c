
/* DWARF original prototype: char *
   c_str(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this) */

char * __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::c_str
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this)

{
  pointer pcVar1;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  pcVar1 = _M_data(this);
  return pcVar1;
}

