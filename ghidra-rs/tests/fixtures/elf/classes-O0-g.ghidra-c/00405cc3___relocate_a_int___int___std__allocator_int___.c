
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* DWARF original name: __relocate_a<int*, int*, std::allocator<int> > */

int * std::__relocate_a<int*,_int*,_std::allocator<int>_>
                (int *__first,int *__last,int *__result,allocator<int> *__alloc)

{
  __enable_if_t piVar1;
  allocator<int> *__alloc_local;
  int *__result_local;
  int *__last_local;
  int *__first_local;
  
  piVar1 = __relocate_a_1<int,_int>(__first,__last,__result,__alloc);
  return piVar1;
}

