
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* int* std::vector<int, std::allocator<int> >::__emplace_back_slow_path<int>(int&&) */

int * __thiscall
std::vector<int,std::allocator<int>>::__emplace_back_slow_path<int>
          (vector<int,std::allocator<int>> *this,int *param_1)

{
  long lVar1;
  ulong uVar2;
  allocator *paVar3;
  int *piVar4;
  int *piVar5;
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  a_Stack_38 [32];
  long local_18;
  
  local_18 = ___stack_chk_guard;
  lVar1 = size_abi_nie220108_(this);
  uVar2 = __recommend_abi_nie220108_(this,lVar1 + 1);
  paVar3 = (allocator *)size_abi_nie220108_(this);
  __split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>::__split_buffer
            ((ulong)a_Stack_38,uVar2,paVar3);
  piVar4 = (int *)__split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
                  ::end_abi_nie220108_(a_Stack_38);
  piVar5 = __to_address_abi_nie220108_<int>(piVar4);
                    /* try { // try from 010230d0 to 01023103 has its CatchHandler @ 0102314c */
  _ZNSt3__116allocator_traitsINS_9allocatorIiEEE9constructB9nie220108IiJiETnNS_9enable_ifIX17__has_construct_vIS2_PT_DpT0_EEiE4typeELi0EEEvRS2_S7_DpOS8_
            (this + 0x10,piVar5,param_1);
  __split_buffer_pointer_layout<std::__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>,int,std::allocator<int>>
  ::__set_sentinel_abi_nie220108_(a_Stack_38,piVar4 + 1);
  __swap_out_circular_buffer(this,(__split_buffer *)a_Stack_38);
  piVar4 = *(int **)(this + 8);
  __split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout>::~__split_buffer
            ((__split_buffer<int,std::allocator<int>,std::__split_buffer_pointer_layout> *)
             a_Stack_38);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return piVar4;
}

