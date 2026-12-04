
/* vector_total(int) */

int vector_total(int param_1)

{
  int iVar1;
  int *piVar2;
  ulong uVar3;
  long in_FS_OFFSET;
  int local_4c;
  int local_48;
  int local_44;
  ulong local_40;
  vector<int,std::allocator<int>> local_38 [24];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  std::vector<int,std::allocator<int>>::vector(local_38);
  for (local_48 = 0; local_48 <= param_1 + 3; local_48 = local_48 + 1) {
    local_4c = local_48 * 5;
                    /* try { // try from 00402f4c to 00402f50 has its CatchHandler @ 00402fc7 */
    std::vector<int,std::allocator<int>>::push_back(local_38,&local_4c);
  }
  local_44 = 0;
  local_40 = 0;
  while( true ) {
    uVar3 = std::vector<int,std::allocator<int>>::size(local_38);
    iVar1 = local_44;
    if (uVar3 <= local_40) break;
    piVar2 = (int *)std::vector<int,std::allocator<int>>::operator[](local_38,local_40);
    local_44 = local_44 + *piVar2;
    local_40 = local_40 + 1;
  }
  std::vector<int,std::allocator<int>>::~vector(local_38);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar1;
}

