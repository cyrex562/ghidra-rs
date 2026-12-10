
/* std::__split_buffer_pointer_layout<std::__split_buffer<int, std::allocator<int>,
   std::__split_buffer_pointer_layout>, int, std::allocator<int>
   >::__set_capacity[abi:nie220108](unsigned long) */

void __thiscall
std::
__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
::__set_capacity_abi_nie220108_
          (__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
           *this,ulong param_1)

{
  *(ulong *)(this + 0x18) = *(long *)this + param_1 * 4;
  return;
}

