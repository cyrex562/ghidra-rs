
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* void std::__libcpp_deallocate[abi:nie220108]<int>(std::__type_identity<int>::type*,
   std::__element_count, unsigned long) */

void std::__libcpp_deallocate_abi_nie220108_<int>(void *param_1,long param_2,align_val_t param_3)

{
  ulong uVar1;
  
  uVar1 = __is_overaligned_for_new_abi_nie220108_(param_3);
  if ((uVar1 & 1) == 0) {
    operator_delete(param_1,param_2 << 2);
  }
  else {
    operator_delete(param_1,param_2 << 2,param_3);
  }
  return;
}

