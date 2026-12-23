
undefined4 unixLockSharedMemory(long param_1,long param_2)

{
  int iVar1;
  int *piVar2;
  undefined4 uVar3;
  uint local_80 [2];
  undefined8 local_78;
  undefined8 uStack_70;
  undefined4 local_60 [2];
  undefined8 local_58;
  undefined8 uStack_50;
  
  uStack_70 = 1;
  local_78 = 0x80;
  local_80[0] = 1;
  iVar1 = (*(code *)PTR_fcntl64_011187c0)(*(undefined4 *)(param_2 + 0x18),5,local_80);
  if (iVar1 != 0) {
    return 0xf0a;
  }
  if ((local_80[0] & 0xffff) == 1) {
LAB_0104df24:
    uVar3 = 5;
  }
  else {
    if ((local_80[0] & 0xffff) != 2) {
LAB_0104df50:
      iVar1 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
      if (iVar1 < 0) {
        return 0;
      }
      local_60[0] = 0;
      uStack_50 = 1;
      local_58 = 0x80;
      iVar1 = (*(code *)PTR_fcntl64_011187c0)(iVar1,6,local_60);
      uVar3 = 5;
      if (iVar1 != -1) {
        uVar3 = 0;
      }
      return uVar3;
    }
    if (*(char *)(param_2 + 0x22) != '\0') {
      *(undefined1 *)(param_2 + 0x23) = 1;
      return 0x508;
    }
    iVar1 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
    if (-1 < iVar1) {
      local_60[0] = 1;
      uStack_50 = 1;
      local_58 = 0x80;
      iVar1 = (*(code *)PTR_fcntl64_011187c0)(iVar1,6,local_60);
      if (iVar1 == -1) goto LAB_0104df24;
    }
    uVar3 = *(undefined4 *)(param_2 + 0x18);
    do {
      iVar1 = (*(code *)PTR_ftruncate64_011187a8)(uVar3,3);
      if (-1 < iVar1) {
        if (iVar1 == 0) goto LAB_0104df50;
        break;
      }
      piVar2 = __errno_location();
    } while (*piVar2 == 4);
    unixLogErrorAtLine(0x120a,"ftruncate",*(undefined8 *)(param_2 + 0x10),0x9776);
    uVar3 = 0x120a;
  }
  return uVar3;
}

