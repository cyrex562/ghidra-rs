
/* std::vector<int, std::allocator<int> >::__annotate_delete[abi:nie220108]() const */

void __thiscall
std::vector<int,std::allocator<int>>::__annotate_delete_abi_nie220108_
          (vector<int,std::allocator<int>> *this)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  
  lVar1 = data_abi_nie220108_(this);
  lVar2 = size_abi_nie220108_(this);
  lVar3 = data_abi_nie220108_(this);
  lVar4 = capacity_abi_nie220108_(this);
                    /* try { // try from 01023b00 to 01023b0b has its CatchHandler @ 01023b1c */
  __annotate_contiguous_container_abi_nie220108_
            (this,(void *)(lVar1 + lVar2 * 4),(void *)(lVar3 + lVar4 * 4));
  return;
}

