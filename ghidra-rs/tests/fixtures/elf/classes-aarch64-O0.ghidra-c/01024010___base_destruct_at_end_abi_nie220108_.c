
/* std::vector<int, std::allocator<int> >::__base_destruct_at_end[abi:nie220108](int*) */

void __thiscall
std::vector<int,std::allocator<int>>::__base_destruct_at_end_abi_nie220108_
          (vector<int,std::allocator<int>> *this,int *param_1)

{
  int *piVar1;
  int *local_28;
  
  local_28 = *(int **)(this + 8);
  while (param_1 != local_28) {
    local_28 = local_28 + -1;
    piVar1 = __to_address_abi_nie220108_<int>(local_28);
                    /* try { // try from 01024070 to 01024073 has its CatchHandler @ 01024094 */
    _ZNSt3__116allocator_traitsINS_9allocatorIiEEE7destroyB9nie220108IiTnNS_9enable_ifIX15__has_destroy_vIS2_PT_EEiE4typeELi0EEEvRS2_S7_
              (this + 0x10,piVar1);
  }
  *(int **)(this + 8) = param_1;
  return;
}

