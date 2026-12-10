
/* std::vector<int, std::allocator<int> >::__swap_layouts[abi:nie220108](std::__split_buffer<int,
   std::allocator<int>, std::__split_buffer_pointer_layout>&) */

void __thiscall
std::vector<int,std::allocator<int>>::__swap_layouts_abi_nie220108_
          (vector<int,std::allocator<int>> *this,__split_buffer *param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  int *piVar4;
  int *piVar5;
  int *piVar6;
  
  piVar5 = *(int **)this;
  piVar6 = *(int **)(this + 8);
  piVar4 = *(int **)(this + 0x10);
  uVar1 = __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
          ::begin_abi_nie220108_
                    ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                      *)param_1);
  uVar2 = __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
          ::__raw_sentinel_abi_nie220108_
                    ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                      *)param_1);
  uVar3 = __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
          ::__raw_capacity_abi_nie220108_
                    ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                      *)param_1);
  *(undefined8 *)this = uVar1;
  *(undefined8 *)(this + 8) = uVar2;
  *(undefined8 *)(this + 0x10) = uVar3;
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__set_valid_range_abi_nie220108_
            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
              *)param_1,piVar5,piVar6);
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__set_capacity_abi_nie220108_
            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
              *)param_1,piVar4);
  return;
}

