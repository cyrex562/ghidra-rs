
/* std::__split_buffer_pointer_layout<std::__split_buffer<int, std::allocator<int>,
   std::__split_buffer_pointer_layout>, int, std::allocator<int> >::capacity[abi:nie220108]() const
    */

long __thiscall
std::
__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
::capacity_abi_nie220108_
          (__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
           *this)

{
  return (*(long *)(this + 0x18) - *(long *)this) / 4;
}

