
/* std::vector<int, std::allocator<int> >::push_back[abi:nie220108](int&&) */

void __thiscall
std::vector<int,std::allocator<int>>::push_back_abi_nie220108_
          (vector<int,std::allocator<int>> *this,int *param_1)

{
  emplace_back<int>(this,param_1);
  return;
}

