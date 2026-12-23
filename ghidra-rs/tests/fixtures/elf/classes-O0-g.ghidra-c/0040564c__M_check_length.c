
/* DWARF original prototype: void
   _M_check_length(basic_string<char,_std::char_traits<char>,_std::allocator<char>_> * this,
   size_type __n1, size_type __n2, char * __s) */

void __thiscall
std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_M_check_length
          (basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this,size_type __n1,
          size_type __n2,char *__s)

{
  size_type sVar1;
  size_type sVar2;
  char *__s_local;
  size_type __n2_local;
  size_type __n1_local;
  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> *this_local;
  
  sVar1 = max_size(this);
  sVar2 = size(this);
  if (sVar1 + (__n1 - sVar2) < __n2) {
    std::__throw_length_error(__s);
  }
  return;
}

