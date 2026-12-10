
/* std::__split_buffer<int, std::allocator<int>,
   std::__split_buffer_pointer_layout>::__destruct_at_end[abi:nie220108](int*,
   std::integral_constant<bool, false>) */

void std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>::
     __destruct_at_end_abi_nie220108_
               (__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                *param_1,int *param_2)

{
  undefined8 uVar1;
  int *piVar2;
  int *local_30;
  
  local_30 = (int *)__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                    ::end_abi_nie220108_(param_1);
  while (param_2 != local_30) {
    uVar1 = __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
            ::__get_allocator_abi_nie220108_(param_1);
    local_30 = local_30 + -1;
    piVar2 = __to_address_abi_nie220108_<int>(local_30);
                    /* try { // try from 01023e24 to 01023e27 has its CatchHandler @ 01023e48 */
    _ZNSt3__116allocator_traitsINS_9allocatorIiEEE7destroyB9nie220108IiTnNS_9enable_ifIX15__has_destroy_vIS2_PT_EEiE4typeELi0EEEvRS2_S7_
              (uVar1,piVar2);
  }
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__set_sentinel_abi_nie220108_(param_1,local_30);
  return;
}

