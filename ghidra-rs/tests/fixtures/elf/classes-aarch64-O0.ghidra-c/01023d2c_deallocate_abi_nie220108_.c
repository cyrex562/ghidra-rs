
/* std::allocator_traits<std::allocator<int> >::deallocate[abi:nie220108](std::allocator<int>&,
   int*, unsigned long) */

void std::allocator_traits<std::allocator<int>>::deallocate_abi_nie220108_
               (allocator *param_1,int *param_2,ulong param_3)

{
  allocator<int>::deallocate_abi_nie220108_((allocator<int> *)param_1,param_2,param_3);
  return;
}

