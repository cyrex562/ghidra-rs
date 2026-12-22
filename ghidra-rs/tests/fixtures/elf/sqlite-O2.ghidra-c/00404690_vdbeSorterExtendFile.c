
void vdbeSorterExtendFile(long param_1,long *param_2,ulong param_3)

{
  long lVar1;
  long in_FS_OFFSET;
  ulong local_30 [2];
  undefined4 local_1c;
  long local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_30[0] = param_3;
  if (((long)param_3 <= (long)*(int *)(param_1 + 0xb8)) && (2 < *(int *)*param_2)) {
    local_1c = 0x1000;
    local_18 = 0;
    (**(code **)((int *)*param_2 + 0x14))(param_2,6,&local_1c);
    lVar1 = 0;
    if (*param_2 != 0) {
      (**(code **)(*param_2 + 0x50))(param_2,5,local_30);
      lVar1 = *param_2;
    }
    (**(code **)(lVar1 + 0x88))(param_2,0,local_30[0] & 0xffffffff,&local_18);
    if (local_18 != 0) {
      (**(code **)(*param_2 + 0x90))(param_2,0);
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

