
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* std::vector<int, std::allocator<int> >::__recommend[abi:nie220108](unsigned long) const */

ulong __thiscall
std::vector<int,std::allocator<int>>::__recommend_abi_nie220108_
          (vector<int,std::allocator<int>> *this,ulong param_1)

{
  ulong uVar1;
  ulong *puVar2;
  ulong local_30;
  ulong local_28;
  ulong local_20;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  local_20 = param_1;
  local_30 = max_size_abi_nie220108_(this);
  if (local_30 < local_20) {
    __throw_length_error_abi_nie220108_();
  }
  uVar1 = capacity_abi_nie220108_(this);
  if (uVar1 < local_30 / 2) {
    local_28 = uVar1 * 2;
    puVar2 = max_abi_nie220108_<unsigned_long>(&local_28,&local_20);
    local_30 = *puVar2;
  }
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return local_30;
}

