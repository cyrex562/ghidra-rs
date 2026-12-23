
/* DWARF original prototype: basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *
   append(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this,
   basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * __str) */

basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::append
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,
          basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *__str)

{
  size_type __n;
  pointer __s;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *pbVar1;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *__str_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  __n = size(__str);
  __s = _M_data(__str);
  pbVar1 = append(this,__s,__n);
  return pbVar1;
}

