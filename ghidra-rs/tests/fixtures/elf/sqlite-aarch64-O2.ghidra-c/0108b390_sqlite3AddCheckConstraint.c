
void sqlite3AddCheckConstraint(long *param_1,long param_2,byte *param_3,byte *param_4)

{
  int iVar1;
  int *piVar2;
  long lVar3;
  long lVar4;
  byte *local_40;
  int local_38;
  
  lVar4 = param_1[0x27];
  lVar3 = *param_1;
  if (((lVar4 == 0) || (*(char *)((long)param_1 + 0x10c) == '\x01')) ||
     ((*(ushort *)
        (*(long *)(*(long *)(*(long *)(lVar3 + 0x20) + (ulong)*(byte *)(lVar3 + 0xc4) * 0x20 + 8) +
                  8) + 0x28) & 1) != 0)) {
    if (param_2 == 0) {
      return;
    }
    sqlite3ExprDeleteNN(lVar3);
    return;
  }
  piVar2 = *(int **)(lVar4 + 0x20);
  if (piVar2 == (int *)0x0) {
    piVar2 = (int *)sqlite3ExprListAppendNew(lVar3,param_2);
  }
  else {
    iVar1 = *piVar2;
    if (iVar1 < piVar2[1]) {
      *piVar2 = iVar1 + 1;
      (piVar2 + (long)iVar1 * 6 + 4)[0] = 0;
      (piVar2 + (long)iVar1 * 6 + 4)[1] = 0;
      (piVar2 + (long)iVar1 * 6 + 6)[0] = 0;
      (piVar2 + (long)iVar1 * 6 + 6)[1] = 0;
      *(long *)(piVar2 + (long)iVar1 * 6 + 2) = param_2;
    }
    else {
      piVar2 = (int *)sqlite3ExprListAppendGrow(lVar3,piVar2,param_2);
    }
  }
  lVar3 = param_1[0xd];
  *(int **)(lVar4 + 0x20) = piVar2;
  if ((int)lVar3 != 0) {
    sqlite3ExprListSetName(param_1,piVar2,param_1 + 0xc,1);
    return;
  }
  local_38 = ((int)param_4 - (int)param_3) + 1;
  do {
    param_3 = param_3 + 1;
    local_38 = local_38 + -1;
  } while ((sqlite3CtypeMap[*param_3] & 1) != 0);
  do {
    param_4 = param_4 + -1;
    local_38 = local_38 + -1;
  } while ((sqlite3CtypeMap[*param_4] & 1) != 0);
  local_40 = param_3;
  sqlite3ExprListSetName(param_1,piVar2,&local_40,1);
  return;
}

