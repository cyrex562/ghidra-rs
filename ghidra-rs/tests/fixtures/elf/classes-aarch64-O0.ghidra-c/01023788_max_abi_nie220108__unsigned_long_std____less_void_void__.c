
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* unsigned long const& std::max[abi:nie220108]<unsigned long, std::__less<void, void> >(unsigned
   long const&, unsigned long const&, std::__less<void, void>) */

ulong * std::max_abi_nie220108_<unsigned_long,std::__less<void,void>>
                  (ulong *param_1,ulong *param_2,__less<void,void> param_3)

{
  bool bVar1;
  ulong *local_38;
  __less<void,void> local_19;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  local_19 = param_3;
  bVar1 = __less<void,void>::operator()[abi_nie220108_<unsigned_long,unsigned_long>
                    (&local_19,param_1,param_2);
  if (bVar1) {
    local_38 = param_2;
  }
  else {
    local_38 = param_1;
  }
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return local_38;
}

