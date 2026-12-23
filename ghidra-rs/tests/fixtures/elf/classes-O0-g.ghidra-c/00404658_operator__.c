
/* DWARF original prototype: basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *
   operator+=(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this,
   basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * __str) */

basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::operator+=
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,
          basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *__str)

{
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *pbVar1;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *__str_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  pbVar1 = append(this,__str);
  return pbVar1;
}

