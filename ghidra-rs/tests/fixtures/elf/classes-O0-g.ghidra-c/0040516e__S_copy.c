
void std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_S_copy
               (char *__d,char *__s,size_type __n)

{
  size_type __n_local;
  char *__s_local;
  char *__d_local;
  
  if (__n == 1) {
    char_traits<char>::assign(__d,__s);
  }
  else {
    char_traits<char>::copy(__d,__s,__n);
  }
  return;
}

