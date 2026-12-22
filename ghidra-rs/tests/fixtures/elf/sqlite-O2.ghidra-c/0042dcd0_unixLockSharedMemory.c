
undefined8 unixLockSharedMemory(long param_1,long param_2)

{
  undefined4 uVar1;
  int iVar2;
  int *piVar3;
  char *pcVar4;
  undefined8 uVar5;
  char *pcVar6;
  long in_FS_OFFSET;
  undefined4 local_78 [2];
  undefined8 local_70;
  undefined8 uStack_68;
  undefined4 local_58 [2];
  undefined8 local_50;
  undefined8 uStack_48;
  long local_30;
  
  uVar5 = 0xf0a;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_78[0] = 1;
  local_70 = 0x80;
  uStack_68 = 1;
  iVar2 = (*(code *)PTR_fcntl64_004db2b0)(*(undefined4 *)(param_2 + 0x18),5,local_78);
  if (iVar2 != 0) goto LAB_0042dd79;
  uVar5 = 0;
  if ((short)local_78[0] == 2) {
    if (*(char *)(param_2 + 0x22) != '\0') {
      *(undefined1 *)(param_2 + 0x23) = 1;
      uVar5 = 0x508;
      goto LAB_0042dd79;
    }
    iVar2 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
    if (-1 < iVar2) {
      local_58[0] = 1;
      local_50 = 0x80;
      uStack_48 = 1;
      iVar2 = (*(code *)PTR_fcntl64_004db2b0)(iVar2,6,local_58);
      if (iVar2 == -1) goto LAB_0042de90;
    }
    uVar1 = *(undefined4 *)(param_2 + 0x18);
    do {
      iVar2 = (*(code *)PTR_ftruncate64_004db298)(uVar1,3);
      if (-1 < iVar2) {
        if (iVar2 == 0) goto LAB_0042dd38;
        break;
      }
      piVar3 = __errno_location();
    } while (*piVar3 == 4);
    piVar3 = __errno_location();
    pcVar6 = *(char **)(param_2 + 0x10);
    iVar2 = *piVar3;
    pcVar4 = strerror(iVar2);
    if (pcVar6 == (char *)0x0) {
      pcVar6 = "";
    }
    uVar5 = 0x120a;
    sqlite3_log(0x120a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9776,iVar2,"ftruncate",pcVar6,pcVar4);
  }
  else {
    if ((short)local_78[0] != 1) {
LAB_0042dd38:
      iVar2 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
      if (-1 < iVar2) {
        local_58[0] = 0;
        local_50 = 0x80;
        uStack_48 = 1;
        iVar2 = (*(code *)PTR_fcntl64_004db2b0)(iVar2,6,local_58);
        if (iVar2 == -1) {
          uVar5 = 5;
        }
      }
      goto LAB_0042dd79;
    }
LAB_0042de90:
    uVar5 = 5;
  }
LAB_0042dd79:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
}

