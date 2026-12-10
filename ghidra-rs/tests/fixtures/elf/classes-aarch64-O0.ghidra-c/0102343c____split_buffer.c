
/* std::__split_buffer<int, std::allocator<int>,
   std::__split_buffer_pointer_layout>::~__split_buffer() */

void __thiscall
std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>::~__split_buffer
          (__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout> *this)

{
  long lVar1;
  allocator *paVar2;
  int *piVar3;
  ulong uVar4;
  
  clear_abi_nie220108_(this);
  lVar1 = __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
          ::__front_cap_abi_nie220108_
                    ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                      *)this);
  if (lVar1 != 0) {
    paVar2 = (allocator *)
             __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
             ::__get_allocator_abi_nie220108_
                       ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                         *)this);
    piVar3 = (int *)__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                    ::__front_cap_abi_nie220108_
                              ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                                *)this);
    uVar4 = __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
            ::capacity_abi_nie220108_
                      ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                        *)this);
    allocator_traits<std::allocator<int>>::deallocate_abi_nie220108_(paVar2,piVar3,uVar4);
  }
  return;
}

