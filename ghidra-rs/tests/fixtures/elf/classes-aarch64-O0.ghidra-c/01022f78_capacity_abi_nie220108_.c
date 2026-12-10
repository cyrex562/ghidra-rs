
/* std::vector<int, std::allocator<int> >::capacity[abi:nie220108]() const */

long __thiscall
std::vector<int,std::allocator<int>>::capacity_abi_nie220108_(vector<int,std::allocator<int>> *this)

{
  return (*(long *)(this + 0x10) - *(long *)this) / 4;
}

