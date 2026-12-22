
undefined8 unixFileLock_isra_0(long param_1,undefined4 param_2,ushort param_3,undefined8 param_4)

{
  undefined8 uVar1;
  long in_FS_OFFSET;
  undefined4 local_38 [2];
  long local_30;
  undefined8 local_28;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = 0;
  if ((param_3 & 3) == 1) {
    if (*(char *)(param_1 + 0x21) == '\0') {
      local_28 = 0x1fe;
      local_38[0] = 1;
      local_30 = (long)(sqlite3PendingByte + 2);
      uVar1 = (*(code *)PTR_fcntl64_004db2b0)(param_2,6,local_38);
      if (-1 < (int)uVar1) {
        *(int *)(param_1 + 0x1c) = *(int *)(param_1 + 0x1c) + 1;
        *(undefined1 *)(param_1 + 0x21) = 1;
      }
    }
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      return uVar1;
    }
  }
  else if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    uVar1 = (*(code *)PTR_fcntl64_004db2b0)(param_2,6,param_4);
    return uVar1;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

