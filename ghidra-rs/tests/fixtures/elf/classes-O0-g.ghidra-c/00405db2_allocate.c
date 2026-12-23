
/* DWARF original prototype: char * allocate(__new_allocator<char> * this, size_type __n, void *
   param_2) */

char * __thiscall
std::__new_allocator<char>::allocate(__new_allocator<char> *this,size_type __n,void *param_2)

{
  char *pcVar1;
  void *param_2_local;
  size_type __n_local;
  __new_allocator<char> *this_local;
  
  if (0x7fffffffffffffff < __n) {
    std::__throw_bad_alloc();
  }
  pcVar1 = operator_new(__n);
  return pcVar1;
}

