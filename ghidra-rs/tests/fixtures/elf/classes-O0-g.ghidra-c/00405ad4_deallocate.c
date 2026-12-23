
/* DWARF original prototype: void deallocate(__new_allocator<char> * this, char * __p, size_type
   __n) */

void __thiscall
std::__new_allocator<char>::deallocate(__new_allocator<char> *this,char *__p,size_type __n)

{
  size_type __n_local;
  char *__p_local;
  __new_allocator<char> *this_local;
  
  operator_delete(__p,__n);
  return;
}

