
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* int& std::vector<int, std::allocator<int> >::emplace_back<int>(int&&) */

int * __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>
          (vector<int,std::allocator<int>> *this,int *param_1)

{
  ulong *local_50;
  int *local_48;
  vector<int,std::allocator<int>> *local_40;
  int *local_38;
  vector<int,std::allocator<int>> *local_30;
  ulong *local_28;
  ulong local_20;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  local_20 = *(ulong *)(this + 8);
  local_50 = &local_20;
  local_48 = param_1;
  local_40 = this;
  local_38 = param_1;
  local_30 = this;
  local_28 = local_50;
  __if_likely_else_abi_nie220108_<std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::_lambda()_1_,std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::_lambda()_2_>
            (local_20 < *(ulong *)(this + 0x10),&local_38,&local_50);
  *(ulong *)(this + 8) = local_20;
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return (int *)(local_20 - 4);
}

