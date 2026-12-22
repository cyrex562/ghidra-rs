
undefined8 sqlite3_bind_zeroblob64(long *param_1,int param_2,ulong param_3)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  int *piVar4;
  int iVar5;
  
  if ((ulong)(long)*(int *)(*param_1 + 0x88) < param_3) {
    uVar2 = apiHandleError(*param_1,0x12);
    return uVar2;
  }
  iVar1 = vdbeUnbind();
  if (iVar1 == 0) {
    piVar4 = (int *)(((long)param_2 + -1) * 0x38 + param_1[0x11]);
    if (((*(byte *)((long)piVar4 + 9) & 0x24) != 0) || (piVar4[8] != 0)) {
      vdbeMemClear(piVar4);
    }
    piVar4[3] = 0;
    *(undefined2 *)(piVar4 + 2) = 0x4010;
    iVar5 = 0;
    if (-1 < (int)param_3) {
      iVar5 = (int)param_3;
    }
    *(undefined1 *)((long)piVar4 + 10) = 1;
    piVar4[4] = 0;
    piVar4[5] = 0;
    *piVar4 = iVar5;
    lVar3 = *param_1;
    if (*(char *)(lVar3 + 99) == '\0') {
      return 0;
    }
  }
  else {
    lVar3 = *param_1;
  }
  uVar2 = apiHandleError(lVar3,iVar1);
  return uVar2;
}

