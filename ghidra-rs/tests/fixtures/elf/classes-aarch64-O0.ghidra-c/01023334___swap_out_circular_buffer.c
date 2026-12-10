
/* std::vector<int, std::allocator<int> >::__swap_out_circular_buffer(std::__split_buffer<int,
   std::allocator<int>, std::__split_buffer_pointer_layout>&) */

void __thiscall
std::vector<int,std::allocator<int>>::__swap_out_circular_buffer
          (vector<int,std::allocator<int>> *this,__split_buffer *param_1)

{
  long lVar1;
  long lVar2;
  int *piVar3;
  int *piVar4;
  int *piVar5;
  int *piVar6;
  ulong uVar7;
  
  __annotate_delete_abi_nie220108_(this);
  lVar1 = __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
          ::begin_abi_nie220108_
                    ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                      *)param_1);
  lVar2 = size_abi_nie220108_(this);
  piVar6 = (int *)(lVar1 + lVar2 * -4);
  piVar3 = __to_address_abi_nie220108_<int>(*(int **)this);
  piVar4 = __to_address_abi_nie220108_<int>(*(int **)(this + 8));
  piVar5 = __to_address_abi_nie220108_<int>(piVar6);
  __uninitialized_allocator_relocate_abi_nie220108_<std::allocator<int>,int*>
            ((allocator *)(this + 0x10),piVar3,piVar4,piVar5);
  piVar3 = (int *)__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                  ::end_abi_nie220108_
                            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                              *)param_1);
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__set_valid_range_abi_nie220108_
            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
              *)param_1,piVar6,piVar3);
  *(undefined8 *)(this + 8) = *(undefined8 *)this;
  __swap_layouts_abi_nie220108_(this,param_1);
  piVar6 = (int *)__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                  ::begin_abi_nie220108_
                            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                              *)param_1);
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__set_data_abi_nie220108_
            ((__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
              *)param_1,piVar6);
  uVar7 = size_abi_nie220108_(this);
  __annotate_new_abi_nie220108_(this,uVar7);
  return;
}

