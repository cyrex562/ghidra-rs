
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* void std::vector<int, std::allocator<int>
   >::__emplace_back_assume_capacity[abi:nie220108]<int>(int&&) */

void __thiscall
std::vector<int,std::allocator<int>>::__emplace_back_assume_capacity_abi_nie220108_<int>
          (vector<int,std::allocator<int>> *this,int *param_1)

{
  int *piVar1;
  _ConstructTransaction a_Stack_30 [8];
  int *local_28;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  _ConstructTransaction::_ConstructTransaction_abi_nie220108_(a_Stack_30,(vector *)this,1);
  piVar1 = __to_address_abi_nie220108_<int>(local_28);
                    /* try { // try from 01022cc0 to 01022cc7 has its CatchHandler @ 01022d0c */
  _ZNSt3__116allocator_traitsINS_9allocatorIiEEE9constructB9nie220108IiJiETnNS_9enable_ifIX17__has_construct_vIS2_PT_DpT0_EEiE4typeELi0EEEvRS2_S7_DpOS8_
            (this + 0x10,piVar1,param_1);
  local_28 = local_28 + 1;
  _ConstructTransaction::~_ConstructTransaction_abi_nie220108_(a_Stack_30);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return;
}

