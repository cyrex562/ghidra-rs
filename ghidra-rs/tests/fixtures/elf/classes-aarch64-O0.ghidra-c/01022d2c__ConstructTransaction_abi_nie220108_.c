
/* std::vector<int, std::allocator<int>
   >::_ConstructTransaction::_ConstructTransaction[abi:nie220108](std::vector<int,
   std::allocator<int> >&, unsigned long) */

void __thiscall
std::vector<int,std::allocator<int>>::_ConstructTransaction::_ConstructTransaction_abi_nie220108_
          (_ConstructTransaction *this,vector *param_1,ulong param_2)

{
  *(vector **)this = param_1;
  *(undefined8 *)(this + 8) = *(undefined8 *)(param_1 + 8);
  *(ulong *)(this + 0x10) = *(long *)(param_1 + 8) + param_2 * 4;
  __annotate_increase_abi_nie220108_(*(vector<int,std::allocator<int>> **)this,param_2);
  return;
}

