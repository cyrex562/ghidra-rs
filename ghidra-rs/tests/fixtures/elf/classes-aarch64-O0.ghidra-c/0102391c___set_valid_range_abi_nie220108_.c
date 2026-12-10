
/* std::__split_buffer_pointer_layout<std::__split_buffer<int, std::allocator<int>,
   std::__split_buffer_pointer_layout>, int, std::allocator<int>
   >::__set_valid_range[abi:nie220108](int*, int*) */

void __thiscall
std::
__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
::__set_valid_range_abi_nie220108_
          (__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
           *this,int *param_1,int *param_2)

{
  *(int **)(this + 8) = param_1;
  *(int **)(this + 0x10) = param_2;
  return;
}

