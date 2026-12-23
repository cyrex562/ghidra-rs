
/* DWARF original prototype: void deallocate(__new_allocator<int> * this, int * __p, size_type __n)
    */

void __thiscall
std::__new_allocator<int>::deallocate(__new_allocator<int> *this,int *__p,size_type __n)

{
  size_type __n_local;
  int *__p_local;
  __new_allocator<int> *this_local;
  
  operator_delete(__p,__n * 4);
  return;
}

