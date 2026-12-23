
/* DWARF original prototype: basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *
   append(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this, char * __s,
   size_type __n) */

basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::append
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,char *__s,
          size_type __n)

{
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *pbVar1;
  size_type __n_local;
  char *__s_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  _M_check_length(this,0,__n,"basic_string::append");
  pbVar1 = _M_append(this,__s,__n);
  return pbVar1;
}

