
void sqlite3SrcListDelete(long param_1,int *param_2)

{
  int *piVar1;
  byte bVar2;
  int *piVar3;
  int iVar4;
  
  if (param_2 == (int *)0x0) {
    return;
  }
  iVar4 = 0;
  piVar3 = param_2 + 2;
  if (0 < *param_2) {
    do {
      if (*(long *)(piVar3 + 2) != 0) {
        sqlite3DbFreeNN(param_1);
      }
      if (*(long *)(piVar3 + 4) != 0) {
        sqlite3DbFreeNN(param_1);
      }
      if (*(long *)(piVar3 + 6) != 0) {
        sqlite3DbFreeNN(param_1);
      }
      bVar2 = *(byte *)((long)piVar3 + 0x3d);
      if ((bVar2 & 2) == 0) {
LAB_00411f56:
        if (((bVar2 & 4) != 0) && (*(long *)(piVar3 + 0x18) != 0)) {
          exprListDeleteNN(param_1);
        }
      }
      else if (*(long *)(piVar3 + 0x18) != 0) {
        sqlite3DbFreeNN(param_1);
        bVar2 = *(byte *)((long)piVar3 + 0x3d);
        goto LAB_00411f56;
      }
      if (*(long *)(piVar3 + 8) != 0) {
        if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
          piVar1 = (int *)(*(long *)(piVar3 + 8) + 0x2c);
          *piVar1 = *piVar1 + -1;
          if (*piVar1 != 0) goto LAB_00411eb8;
        }
        deleteTable(param_1);
      }
LAB_00411eb8:
      if (*(long *)(piVar3 + 10) != 0) {
        clearSelect(param_1,*(long *)(piVar3 + 10),1);
      }
      if (*(long *)(piVar3 + 0x12) != 0) {
        sqlite3ExprDeleteNN(param_1);
      }
      if (*(long *)(piVar3 + 0x14) != 0) {
        sqlite3IdListDelete_part_0(param_1);
      }
      iVar4 = iVar4 + 1;
      piVar3 = piVar3 + 0x1c;
    } while (iVar4 < *param_2);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

