
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* int* std::__libcpp_allocate[abi:nie220108]<int>(std::__element_count, unsigned long) */

int * std::__libcpp_allocate_abi_nie220108_<int>(long param_1,align_val_t param_2)

{
  ulong uVar1;
  int *local_18;
  
  uVar1 = __is_overaligned_for_new_abi_nie220108_(param_2);
  if ((uVar1 & 1) == 0) {
    local_18 = operator_new(param_1 << 2);
  }
  else {
    local_18 = operator_new(param_1 << 2,param_2);
  }
  return local_18;
}

