
pointer std::vector<int,_std::allocator<int>_>::_S_relocate
                  (pointer __first,pointer __last,pointer __result,_Tp_alloc_type *__alloc)

{
  int *piVar1;
  _Tp_alloc_type *__alloc_local;
  pointer __result_local;
  pointer __last_local;
  pointer __first_local;
  
  piVar1 = __relocate_a<int*,_int*,_std::allocator<int>_>(__first,__last,__result,__alloc);
  return piVar1;
}

