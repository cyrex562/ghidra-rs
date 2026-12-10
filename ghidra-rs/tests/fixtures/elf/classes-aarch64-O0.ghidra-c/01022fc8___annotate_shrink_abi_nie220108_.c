
/* std::vector<int, std::allocator<int> >::__annotate_shrink[abi:nie220108](unsigned long) const */

void __thiscall
std::vector<int,std::allocator<int>>::__annotate_shrink_abi_nie220108_
          (vector<int,std::allocator<int>> *this,ulong param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  
  lVar1 = data_abi_nie220108_(this);
  lVar2 = data_abi_nie220108_(this);
  lVar3 = size_abi_nie220108_(this);
                    /* try { // try from 01023024 to 0102302f has its CatchHandler @ 01023040 */
  __annotate_contiguous_container_abi_nie220108_
            (this,(void *)(lVar1 + param_1 * 4),(void *)(lVar2 + lVar3 * 4));
  return;
}

