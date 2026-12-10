
/* std::vector<int, std::allocator<int> >::__annotate_contiguous_container[abi:nie220108](void
   const*, void const*) const */

void __thiscall
std::vector<int,std::allocator<int>>::__annotate_contiguous_container_abi_nie220108_
          (vector<int,std::allocator<int>> *this,void *param_1,void *param_2)

{
  void *pvVar1;
  long lVar2;
  long lVar3;
  
  pvVar1 = (void *)data_abi_nie220108_(this);
  lVar2 = data_abi_nie220108_(this);
  lVar3 = capacity_abi_nie220108_(this);
  __annotate_contiguous_container_abi_nie220108_<std::allocator<int>>
            (pvVar1,(void *)(lVar2 + lVar3 * 4),param_1,param_2);
  return;
}

