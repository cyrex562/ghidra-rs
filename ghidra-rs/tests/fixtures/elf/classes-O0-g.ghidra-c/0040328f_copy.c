
char_type * std::char_traits<char>::copy(char_type *__s1,char_type *__s2,size_t __n)

{
  size_t __n_local;
  char_type *__s2_local;
  char_type *__s1_local;
  
  if (__n != 0) {
    __s1 = memcpy(__s1,__s2,__n);
  }
  return __s1;
}

