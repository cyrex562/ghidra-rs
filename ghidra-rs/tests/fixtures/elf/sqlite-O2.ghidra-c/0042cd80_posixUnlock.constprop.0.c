
undefined8 posixUnlock_constprop_0(long param_1,int param_2)

{
  long lVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  undefined8 uVar5;
  long lVar6;
  long in_FS_OFFSET;
  undefined4 local_48 [2];
  undefined1 local_40 [16];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 < (int)(uint)*(byte *)(param_1 + 0x1c)) {
    lVar1 = *(long *)(param_1 + 0x10);
    if (1 < *(byte *)(param_1 + 0x1c)) {
      lVar6 = lVar1;
      if (param_2 == 1) {
        local_48[0] = 0;
        local_40._8_8_ = 0x1fe;
        local_40._0_8_ = (long)(sqlite3PendingByte + 2);
        iVar2 = unixFileLock_isra_0(lVar1,*(undefined4 *)(param_1 + 0x18),
                                    *(undefined2 *)(param_1 + 0x1e));
        if (iVar2 != 0) {
          piVar4 = __errno_location();
          *(int *)(param_1 + 0x20) = *piVar4;
          uVar5 = 0x90a;
          goto LAB_0042ce26;
        }
        lVar6 = *(long *)(param_1 + 0x10);
      }
      local_48[0] = 2;
      local_40._8_8_ = 2;
      local_40._0_8_ = (long)sqlite3PendingByte;
      iVar2 = unixFileLock_isra_0(lVar6,*(undefined4 *)(param_1 + 0x18),
                                  *(undefined2 *)(param_1 + 0x1e),local_48);
      if (iVar2 == 0) {
        *(undefined1 *)(lVar1 + 0x20) = 1;
        goto LAB_0042cdfa;
      }
      piVar4 = __errno_location();
      *(int *)(param_1 + 0x20) = *piVar4;
LAB_0042cf02:
      uVar5 = 0x80a;
      goto LAB_0042ce26;
    }
LAB_0042cdfa:
    if (param_2 == 0) {
      piVar4 = (int *)(lVar1 + 0x18);
      *piVar4 = *piVar4 + -1;
      if (*piVar4 == 0) {
        local_48[0] = 2;
        local_40 = (undefined1  [16])0x0;
        iVar3 = unixFileLock_isra_0(*(undefined8 *)(param_1 + 0x10),*(undefined4 *)(param_1 + 0x18),
                                    *(undefined2 *)(param_1 + 0x1e),local_48);
        iVar2 = *(int *)(lVar1 + 0x1c) + -1;
        if (iVar3 != 0) {
          piVar4 = __errno_location();
          *(int *)(param_1 + 0x20) = *piVar4;
          *(undefined1 *)(lVar1 + 0x20) = 0;
          *(undefined1 *)(param_1 + 0x1c) = 0;
          *(int *)(lVar1 + 0x1c) = iVar2;
          if (iVar2 == 0) {
            closePendingFds(param_1);
          }
          goto LAB_0042cf02;
        }
        *(undefined1 *)(lVar1 + 0x20) = 0;
        *(int *)(lVar1 + 0x1c) = iVar2;
      }
      else {
        piVar4 = (int *)(lVar1 + 0x1c);
        *piVar4 = *piVar4 + -1;
        iVar2 = *piVar4;
      }
      if (iVar2 == 0) {
        closePendingFds(param_1);
      }
    }
    *(char *)(param_1 + 0x1c) = (char)param_2;
  }
  uVar5 = 0;
LAB_0042ce26:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
}

