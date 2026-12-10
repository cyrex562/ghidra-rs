
/* std::vector<int, std::allocator<int> >::__annotate_increase[abi:nie220108](unsigned long) const
    */

void __thiscall
std::vector<int,std::allocator<int>>::__annotate_increase_abi_nie220108_
          (vector<int,std::allocator<int>> *this,ulong param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  
  lVar1 = data_abi_nie220108_(this);
  lVar2 = size_abi_nie220108_(this);
  lVar3 = data_abi_nie220108_(this);
  lVar4 = size_abi_nie220108_(this);
                    /* try { // try from 01022ea4 to 01022eb3 has its CatchHandler @ 01022ec4 */
  __annotate_contiguous_container_abi_nie220108_
            (this,(void *)(lVar1 + lVar2 * 4),(void *)(lVar3 + lVar4 * 4 + param_1 * 4));
  return;
}

