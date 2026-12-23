
/* DWARF original prototype: ulong operator()(type * __closure, char * __p, size_t __n) */

ulong __thiscall
std::remove_reference<std::__cxx11::to_string(int)::<lambda(char*,_std::size_t)>&>::type::operator()
          (void *this,char *__p,size_t __n)

{
  size_t __n_local;
  char *__p_local;
  bool *__neg;
  
  *__p = '-';
  __detail::__to_chars_10_impl<unsigned_int>
            (__p + *(byte *)this,*(uint *)((long)this + 4),*(uint *)((long)this + 8));
  return __n;
}

