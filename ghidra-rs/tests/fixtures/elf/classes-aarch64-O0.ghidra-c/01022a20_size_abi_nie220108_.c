
/* std::vector<int, std::allocator<int> >::size[abi:nie220108]() const */

long __thiscall
std::vector<int,std::allocator<int>>::size_abi_nie220108_(vector<int,std::allocator<int>> *this)

{
  return (*(long *)(this + 8) - *(long *)this) / 4;
}

