
undefined8 sqlite3ResolveOrderGroupBy(long *param_1,long param_2,int *param_3,undefined8 param_4)

{
  ushort uVar1;
  int *piVar2;
  undefined8 uVar3;
  int *piVar4;
  int iVar5;
  
  if (((param_3 == (int *)0x0) || (*(char *)(*param_1 + 99) != '\0')) ||
     (1 < *(byte *)((long)param_1 + 0x10c))) {
    return 0;
  }
  if (*(int *)(*param_1 + 0x90) < *param_3) {
    sqlite3ErrorMsg(param_1,"too many terms in %s BY clause",param_4);
LAB_004336c0:
    uVar3 = 1;
  }
  else {
    if (0 < *param_3) {
      piVar2 = *(int **)(param_2 + 0x20);
      piVar4 = param_3 + 2;
      iVar5 = 0;
      do {
        uVar1 = *(ushort *)(piVar4 + 5);
        if (uVar1 != 0) {
          if (*piVar2 < (int)(uint)uVar1) {
            sqlite3ErrorMsg(param_1,"%r %s BY term out of range - should be between 1 and %d",
                            iVar5 + 1,param_4);
            goto LAB_004336c0;
          }
          resolveAlias(param_1,piVar2,uVar1 - 1,*(undefined8 *)piVar4,0);
        }
        iVar5 = iVar5 + 1;
        piVar4 = piVar4 + 6;
      } while (iVar5 < *param_3);
    }
    uVar3 = 0;
  }
  return uVar3;
}

