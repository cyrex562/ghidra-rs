
undefined8 vdbePmaReadBlob(long *param_1,int param_2,long *param_3)

{
  undefined8 uVar1;
  void *__dest;
  int iVar2;
  long lVar3;
  int iVar4;
  int iVar5;
  long lVar6;
  long in_FS_OFFSET;
  void *local_48;
  long local_40;
  
  lVar6 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1[8] == 0) {
    iVar2 = (int)param_1[7];
    lVar3 = lVar6 % (long)iVar2;
    if (lVar3 == 0) {
      if (param_1[1] - lVar6 <= (long)iVar2) {
        iVar2 = (int)param_1[1] - (int)lVar6;
      }
      uVar1 = (**(code **)(*(long *)param_1[3] + 0x10))((long *)param_1[3],param_1[6],iVar2);
      if ((int)uVar1 != 0) goto LAB_004089c0;
      iVar2 = (int)param_1[7];
    }
    iVar2 = iVar2 - (int)lVar3;
    if (iVar2 < param_2) {
      if ((int)param_1[2] < param_2) {
        lVar6 = (long)(int)param_1[2] * 2;
        if (lVar6 < 0x80) {
          lVar6 = 0x80;
        }
        for (; lVar6 < param_2; lVar6 = lVar6 * 2) {
        }
        __dest = (void *)sqlite3Realloc(param_1[4],lVar6);
        if (__dest == (void *)0x0) {
          uVar1 = 7;
          goto LAB_004089c0;
        }
        *(int *)(param_1 + 2) = (int)lVar6;
        param_1[4] = (long)__dest;
      }
      else {
        __dest = (void *)param_1[4];
      }
      memcpy(__dest,(void *)(param_1[6] + lVar3),(long)iVar2);
      *param_1 = *param_1 + (long)iVar2;
      iVar2 = param_2 - iVar2;
      do {
        iVar5 = (int)param_1[7];
        if (iVar2 <= (int)param_1[7]) {
          iVar5 = iVar2;
        }
        uVar1 = vdbePmaReadBlob(param_1,iVar5,&local_48);
        if ((int)uVar1 != 0) goto LAB_004089c0;
        iVar4 = param_2 - iVar2;
        iVar2 = iVar2 - iVar5;
        memcpy((void *)((long)iVar4 + param_1[4]),local_48,(long)iVar5);
      } while (0 < iVar2);
      *param_3 = param_1[4];
    }
    else {
      *param_3 = lVar3 + param_1[6];
      *param_1 = *param_1 + (long)param_2;
    }
  }
  else {
    *param_3 = param_1[8] + lVar6;
    *param_1 = param_2 + lVar6;
  }
  uVar1 = 0;
LAB_004089c0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar1;
}

