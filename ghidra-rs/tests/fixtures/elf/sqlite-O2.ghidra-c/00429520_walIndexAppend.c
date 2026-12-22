
int walIndexAppend(undefined8 param_1,int param_2,int param_3)

{
  long lVar1;
  int iVar2;
  short *psVar3;
  int *piVar4;
  int iVar5;
  uint uVar6;
  long in_FS_OFFSET;
  long local_38;
  void *local_30;
  int local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_38 = 0;
  local_30 = (void *)0x0;
  iVar2 = walHashGet(param_1,(ulong)(param_2 + 0x1000) - 0xfdf >> 0xc,&local_38);
  lVar1 = local_38;
  if (iVar2 == 0) {
    param_2 = param_2 - local_28;
    if (param_2 == 1) {
      piVar4 = memset(local_30,0,(long)(((int)local_38 + 0x4000) - (int)local_30));
      iVar5 = *piVar4;
    }
    else {
      piVar4 = (int *)((long)local_30 + (long)param_2 * 4 + -4);
      iVar5 = *piVar4;
    }
    if (iVar5 != 0) {
      walCleanupHash(param_1);
    }
    uVar6 = param_3 * 0x17f;
    psVar3 = (short *)(lVar1 + (ulong)(uVar6 & 0x1fff) * 2);
    if (*psVar3 != 0) {
      iVar5 = param_2;
      do {
        if (iVar5 == 0) {
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xf069,
                      "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
          iVar2 = 0xb;
          goto LAB_0042964f;
        }
        uVar6 = (uVar6 & 0x1fff) + 1;
        iVar5 = iVar5 + -1;
        psVar3 = (short *)(lVar1 + (ulong)(uVar6 & 0x1fff) * 2);
      } while (*psVar3 != 0);
    }
    *piVar4 = param_3;
    *psVar3 = (short)param_2;
  }
LAB_0042964f:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar2;
}

