
/* DWARF original prototype: int * allocate(__new_allocator<int> * this, size_type __n, void *
   param_2) */

int * __thiscall
std::__new_allocator<int>::allocate(__new_allocator<int> *this,size_type __n,void *param_2)

{
  int *piVar1;
  void *param_2_local;
  size_type __n_local;
  __new_allocator<int> *this_local;
  
  if (0x1fffffffffffffff < __n) {
    if (0x3fffffffffffffff < __n) {
      std::__throw_bad_array_new_length();
    }
    std::__throw_bad_alloc();
  }
  piVar1 = operator_new(__n << 2);
  return piVar1;
}

