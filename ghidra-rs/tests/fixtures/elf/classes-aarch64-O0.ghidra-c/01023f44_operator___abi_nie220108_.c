
/* std::vector<int, std::allocator<int> >::__destroy_vector::operator()[abi:nie220108]() */

void __thiscall
std::vector<int,std::allocator<int>>::__destroy_vector::operator()[abi_nie220108_
          (__destroy_vector *this)

{
  ulong uVar1;
  long lVar2;
  int *piVar3;
  
  if (**(long **)this != 0) {
    clear_abi_nie220108_(*(vector<int,std::allocator<int>> **)this);
    __annotate_delete_abi_nie220108_(*(vector<int,std::allocator<int>> **)this);
    lVar2 = *(long *)this;
    piVar3 = (int *)**(undefined8 **)this;
    uVar1 = capacity_abi_nie220108_(*(vector<int,std::allocator<int>> **)this);
    allocator_traits<std::allocator<int>>::deallocate_abi_nie220108_
              ((allocator *)(lVar2 + 0x10),piVar3,uVar1);
  }
  return;
}

