
/* std::__split_buffer<int, std::allocator<int>,
   std::__split_buffer_pointer_layout>::clear[abi:nie220108]() */

void __thiscall
std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>::
clear_abi_nie220108_
          (__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout> *this)

{
  int *piVar1;
  
  piVar1 = (int *)__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                  ::begin_abi_nie220108_
                            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                              *)this);
  __destruct_at_end_abi_nie220108_(this,piVar1);
  return;
}

