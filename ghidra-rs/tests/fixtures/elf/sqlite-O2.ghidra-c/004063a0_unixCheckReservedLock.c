
undefined8 unixCheckReservedLock(long param_1,uint *param_2)

{
  undefined8 uVar1;
  int *piVar2;
  uint uVar3;
  long in_FS_OFFSET;
  undefined4 local_38 [2];
  long local_30;
  undefined8 local_28;
  long local_10;
  
  uVar3 = 1;
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = 0;
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 0x20) < 2) &&
     (uVar3 = 0, *(char *)(*(long *)(param_1 + 0x10) + 0x21) == '\0')) {
    local_38[0] = 1;
    local_28 = 1;
    local_30 = (long)(sqlite3PendingByte + 1);
    uVar1 = (*(code *)PTR_fcntl64_004db2b0)(*(undefined4 *)(param_1 + 0x18),5,local_38);
    if ((int)uVar1 == 0) {
      uVar3 = (uint)((short)local_38[0] != 2);
    }
    else {
      piVar2 = __errno_location();
      uVar3 = 0;
      *(int *)(param_1 + 0x20) = *piVar2;
      uVar1 = 0xe0a;
    }
  }
  *param_2 = uVar3;
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar1;
}

