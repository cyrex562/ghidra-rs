
/* std::vector<int, std::allocator<int> >::clear[abi:nie220108]() */

void __thiscall
std::vector<int,std::allocator<int>>::clear_abi_nie220108_(vector<int,std::allocator<int>> *this)

{
  ulong uVar1;
  
  uVar1 = size_abi_nie220108_(this);
  __base_destruct_at_end_abi_nie220108_(this,*(int **)this);
  __annotate_shrink_abi_nie220108_(this,uVar1);
  return;
}

