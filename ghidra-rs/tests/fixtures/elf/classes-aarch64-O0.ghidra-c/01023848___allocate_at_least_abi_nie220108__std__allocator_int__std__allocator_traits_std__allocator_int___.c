
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::__allocation_result<std::allocator_traits<std::allocator<int> >::pointer,
   std::allocator_traits<std::allocator<int> >::size_type>
   std::__allocate_at_least[abi:nie220108]<std::allocator<int>,
   std::allocator_traits<std::allocator<int> > >(std::allocator<int>&, unsigned long) */

undefined1  [16]
std::
__allocate_at_least_abi_nie220108_<std::allocator<int>,std::allocator_traits<std::allocator<int>>>
          (allocator *param_1,ulong param_2)

{
  undefined1 auVar1 [16];
  int *piVar2;
  undefined8 local_28;
  undefined8 local_20;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  piVar2 = (int *)allocator<int>::allocate_abi_nie220108_((allocator<int> *)param_1,param_2);
  __allocation_result<int*,unsigned_long>::__allocation_result_abi_nie220108_
            ((__allocation_result<int*,unsigned_long> *)&local_28,piVar2,param_2);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  auVar1._8_8_ = local_20;
  auVar1._0_8_ = local_28;
  return auVar1;
}

