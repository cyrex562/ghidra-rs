
/* std::__split_buffer<int, std::allocator<int>,
   std::__split_buffer_pointer_layout>::__split_buffer(unsigned long, unsigned long,
   std::allocator<int>&) */

void std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>::__split_buffer
               (ulong param_1,ulong param_2,allocator *param_3)

{
  int *piVar1;
  allocator *paVar2;
  long lVar3;
  undefined1 auVar4 [16];
  ulong local_20;
  
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__split_buffer_pointer_layout_abi_nie220108_((allocator *)param_1);
  local_20 = param_2;
  if (param_2 != 0) {
    paVar2 = (allocator *)
             __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
             ::__get_allocator_abi_nie220108_
                       ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                         *)param_1);
    auVar4 = __allocate_at_least_abi_nie220108_<std::allocator<int>,std::allocator_traits<std::allocator<int>>>
                       (paVar2,param_2);
    local_20 = auVar4._8_8_;
    __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
    ::__set_data_abi_nie220108_
              ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                *)param_1,auVar4._0_8_);
  }
  lVar3 = __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
          ::__front_cap_abi_nie220108_
                    ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                      *)param_1);
  piVar1 = (int *)(lVar3 + (long)param_3 * 4);
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__set_valid_range_abi_nie220108_
            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
              *)param_1,piVar1,piVar1);
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__set_capacity_abi_nie220108_
            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
              *)param_1,local_20);
  return;
}

