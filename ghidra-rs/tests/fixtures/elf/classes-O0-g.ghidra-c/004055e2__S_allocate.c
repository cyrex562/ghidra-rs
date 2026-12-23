
pointer std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::_S_allocate
                  (_Char_alloc_type *__a,size_type __n)

{
  char *pcVar1;
  size_type __n_local;
  _Char_alloc_type *__a_local;
  pointer __p;
  
  pcVar1 = __new_allocator<char>::allocate(&__a->super___new_allocator<char>,__n,(void *)0x0);
  return pcVar1;
}

