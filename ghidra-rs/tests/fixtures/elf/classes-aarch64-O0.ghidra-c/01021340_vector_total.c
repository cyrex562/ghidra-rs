
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* vector_total(int) */

int vector_total(int param_1)

{
  ulong uVar1;
  int *piVar2;
  ulong local_58;
  int local_50;
  int local_3c;
  int local_34;
  vector<int,std::allocator<int>> avStack_30 [24];
  long local_18;
  
  local_18 = ___stack_chk_guard;
  std::vector<int,std::allocator<int>>::vector_abi_nie220108_(avStack_30);
  for (local_3c = 0; local_3c < param_1 + 4; local_3c = local_3c + 1) {
    local_34 = local_3c * 5;
                    /* try { // try from 0102139c to 010213a3 has its CatchHandler @ 010213bc */
    std::vector<int,std::allocator<int>>::push_back_abi_nie220108_(avStack_30,&local_34);
  }
  local_50 = 0;
  local_58 = 0;
  while( true ) {
    uVar1 = std::vector<int,std::allocator<int>>::size_abi_nie220108_(avStack_30);
    if (uVar1 <= local_58) break;
    piVar2 = (int *)std::vector<int,std::allocator<int>>::operator[][abi_nie220108_
                              (avStack_30,local_58);
    local_50 = local_50 + *piVar2;
    local_58 = local_58 + 1;
  }
  std::vector<int,std::allocator<int>>::~vector_abi_nie220108_(avStack_30);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return local_50;
}

