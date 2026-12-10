
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* std::vector<int, std::allocator<int> >::~vector[abi:nie220108]() */

void __thiscall
std::vector<int,std::allocator<int>>::~vector_abi_nie220108_(vector<int,std::allocator<int>> *this)

{
  __destroy_vector a_Stack_20 [8];
  long local_18;
  
  local_18 = ___stack_chk_guard;
                    /* try { // try from 01022a90 to 01022aa3 has its CatchHandler @ 01022ad4 */
  __destroy_vector::__destroy_vector_abi_nie220108_(a_Stack_20,(vector *)this);
  __destroy_vector::operator()[abi_nie220108_(a_Stack_20);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return;
}

