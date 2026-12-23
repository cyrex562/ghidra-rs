
undefined8 unixCheckReservedLock(long param_1,uint *param_2)

{
  undefined8 uVar1;
  int *piVar2;
  uint uVar3;
  undefined4 local_40 [2];
  long local_38;
  undefined8 uStack_30;
  
  if (1 < *(byte *)(*(long *)(param_1 + 0x10) + 0x20)) {
    *param_2 = 1;
    return 0;
  }
  if (*(char *)(*(long *)(param_1 + 0x10) + 0x21) != '\0') {
    *param_2 = 0;
    return 0;
  }
  local_38 = (long)sqlite3PendingByte + 1;
  local_40[0] = 1;
  uStack_30 = 1;
  uVar1 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_1 + 0x18),5,local_40);
  if ((int)uVar1 == 0) {
    uVar3 = (uint)((short)local_40[0] != 2);
  }
  else {
    piVar2 = __errno_location();
    uVar3 = 0;
    uVar1 = 0xe0a;
    *(int *)(param_1 + 0x20) = *piVar2;
  }
  *param_2 = uVar3;
  return uVar1;
}

