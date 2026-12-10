
/* std::vector<int, std::allocator<int> >::__annotate_new[abi:nie220108](unsigned long) const */

void __thiscall
std::vector<int,std::allocator<int>>::__annotate_new_abi_nie220108_
          (vector<int,std::allocator<int>> *this,ulong param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  
  lVar1 = data_abi_nie220108_(this);
  lVar2 = capacity_abi_nie220108_(this);
  lVar3 = data_abi_nie220108_(this);
                    /* try { // try from 01023c88 to 01023c93 has its CatchHandler @ 01023ca4 */
  __annotate_contiguous_container_abi_nie220108_
            (this,(void *)(lVar1 + lVar2 * 4),(void *)(lVar3 + param_1 * 4));
  return;
}

