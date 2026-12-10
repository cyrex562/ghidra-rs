
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* void std::__uninitialized_allocator_relocate[abi:nie220108]<std::allocator<int>,
   int*>(std::allocator<int>&, int*, int*, int*) */

void std::__uninitialized_allocator_relocate_abi_nie220108_<std::allocator<int>,int*>
               (allocator *param_1,int *param_2,int *param_3,int *param_4)

{
  int *__dest;
  int *__src;
  
  __dest = __to_address_abi_nie220108_<int>(param_4);
  __src = __to_address_abi_nie220108_<int>(param_2);
  memcpy(__dest,__src,(((long)param_3 - (long)param_2) / 4) * 4);
  return;
}

