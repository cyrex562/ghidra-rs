
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* std::vector<int, std::allocator<int> >::max_size[abi:nie220108]() const */

ulong __thiscall
std::vector<int,std::allocator<int>>::max_size_abi_nie220108_(vector<int,std::allocator<int>> *this)

{
  ulong *puVar1;
  ulong local_28;
  ulong local_20;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  local_20 = _ZNSt3__116allocator_traitsINS_9allocatorIiEEE8max_sizeB9nie220108IS2_TnNS_9enable_ifIX16__has_max_size_vIKT_EEiE4typeELi0EEEmRKS2_
                       (this + 0x10);
  local_28 = numeric_limits<long>::max_abi_nie220108_();
                    /* try { // try from 010234fc to 01023503 has its CatchHandler @ 01023544 */
  puVar1 = min_abi_nie220108_<unsigned_long>(&local_20,&local_28);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return *puVar1;
}

