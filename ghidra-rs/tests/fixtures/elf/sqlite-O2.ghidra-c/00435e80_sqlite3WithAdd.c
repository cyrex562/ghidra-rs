
int * sqlite3WithAdd(long *param_1,int *param_2,long *param_3)

{
  byte bVar1;
  char cVar2;
  long lVar3;
  long lVar4;
  int *piVar5;
  long lVar6;
  ulong uVar7;
  long lVar8;
  int iVar9;
  long *plVar10;
  
  if (param_3 == (long *)0x0) {
    return param_2;
  }
  lVar3 = *param_1;
  lVar4 = *param_3;
  if (lVar4 == 0) {
    if (param_2 != (int *)0x0) {
LAB_00435f27:
      iVar9 = *param_2;
      goto LAB_00435f2a;
    }
LAB_00435fda:
    piVar5 = (int *)sqlite3DbMallocZero(lVar3,0x40);
    goto LAB_00435feb;
  }
  if (param_2 == (int *)0x0) goto LAB_00435fda;
  iVar9 = *param_2;
  if (0 < iVar9) {
    plVar10 = (long *)(param_2 + 4);
    iVar9 = 0;
LAB_00435ed0:
    lVar8 = 0;
    do {
      bVar1 = *(byte *)(lVar4 + lVar8);
      if (bVar1 == *(byte *)(*plVar10 + lVar8)) {
        if (bVar1 == 0) goto code_r0x00435eff;
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(*plVar10 + lVar8)])
      goto LAB_00435f1a;
      lVar8 = lVar8 + 1;
    } while( true );
  }
LAB_00435f2a:
  uVar7 = (long)iVar9 * 0x30 + 0x40;
  if (param_2 < *(int **)(lVar3 + 0x1e8)) {
    piVar5 = param_2;
    if (param_2 < *(int **)(lVar3 + 0x1d8)) {
      if ((param_2 < *(int **)(lVar3 + 0x1e0)) || (*(ushort *)(lVar3 + 0x19e) < uVar7))
      goto LAB_00435f6c;
    }
    else if (0x80 < uVar7) {
      piVar5 = (int *)dbReallocFinish(lVar3,param_2);
      goto LAB_00435f7b;
    }
LAB_00435feb:
    cVar2 = *(char *)(lVar3 + 99);
  }
  else {
LAB_00435f6c:
    piVar5 = (int *)dbReallocFinish(lVar3,param_2);
LAB_00435f7b:
    cVar2 = *(char *)(lVar3 + 99);
  }
  if (cVar2 == '\0') {
    lVar6 = (long)*piVar5;
    lVar4 = *param_3;
    lVar8 = param_3[1];
    *piVar5 = *piVar5 + 1;
    *(long *)(piVar5 + lVar6 * 0xc + 4) = lVar4;
    *(long *)((long)(piVar5 + lVar6 * 0xc + 4) + 8) = lVar8;
    lVar4 = param_3[3];
    *(long *)(piVar5 + lVar6 * 0xc + 8) = param_3[2];
    *(long *)((long)(piVar5 + lVar6 * 0xc + 8) + 8) = lVar4;
    lVar4 = param_3[5];
    *(long *)(piVar5 + lVar6 * 0xc + 0xc) = param_3[4];
    *(long *)((long)(piVar5 + lVar6 * 0xc + 0xc) + 8) = lVar4;
    sqlite3DbFreeNN(lVar3,param_3);
    return piVar5;
  }
  if (param_3[1] != 0) {
    exprListDeleteNN();
  }
  if (param_3[2] != 0) {
    clearSelect(lVar3,param_3[2],1);
  }
  if (*param_3 != 0) {
    sqlite3DbFreeNN(lVar3);
  }
  sqlite3DbFreeNN(lVar3,param_3);
  return param_2;
code_r0x00435eff:
  sqlite3ErrorMsg(param_1,"duplicate WITH table name: %s",lVar4);
LAB_00435f1a:
  iVar9 = iVar9 + 1;
  plVar10 = plVar10 + 6;
  if (*param_2 <= iVar9) goto LAB_00435f27;
  goto LAB_00435ed0;
}

