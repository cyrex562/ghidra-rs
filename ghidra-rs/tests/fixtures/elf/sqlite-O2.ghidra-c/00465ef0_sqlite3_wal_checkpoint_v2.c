
ulong sqlite3_wal_checkpoint_v2
                (long param_1,char *param_2,ulong param_3,undefined4 *param_4,undefined4 *param_5)

{
  char cVar1;
  int iVar2;
  ulong uVar3;
  
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = 0xffffffff;
  }
  if (param_5 != (undefined4 *)0x0) {
    *param_5 = 0xffffffff;
  }
  if (3 < (uint)param_3) {
    return 0x15;
  }
  iVar2 = 0xc;
  if ((param_2 == (char *)0x0) || (*param_2 == '\0')) {
LAB_00465f34:
    *(undefined4 *)(param_1 + 0x288) = 0;
    uVar3 = sqlite3Checkpoint(param_1,iVar2,param_3,param_4);
    *(int *)(param_1 + 0x50) = (int)uVar3;
    if ((int)uVar3 == 0) {
      if (*(long *)(param_1 + 0x188) == 0) {
        cVar1 = *(char *)(param_1 + 99);
      }
      else {
        sqlite3ErrorFinish(param_1,0);
        cVar1 = *(char *)(param_1 + 99);
        uVar3 = uVar3 & 0xffffffff;
      }
      if (cVar1 == '\0') goto LAB_00465f73;
    }
    else {
      sqlite3ErrorFinish(param_1,uVar3 & 0xffffffff);
      uVar3 = uVar3 & 0xffffffff;
    }
  }
  else {
    iVar2 = sqlite3FindDbName(param_1,param_2);
    param_3 = param_3 & 0xffffffff;
    if (-1 < iVar2) goto LAB_00465f34;
    sqlite3ErrorWithMsg(param_1,1,"unknown database: %s",param_2,param_5);
    uVar3 = 1;
  }
  uVar3 = apiHandleError(param_1,uVar3 & 0xffffffff);
LAB_00465f73:
  if (*(int *)(param_1 + 0xd0) == 0) {
    *(undefined4 *)(param_1 + 400) = 0;
  }
  return uVar3;
}

