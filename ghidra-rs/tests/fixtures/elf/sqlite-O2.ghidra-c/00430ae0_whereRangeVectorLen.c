
int whereRangeVectorLen(undefined8 param_1,int param_2,long param_3,int param_4,long *param_5)

{
  short sVar1;
  long lVar2;
  char cVar3;
  byte bVar4;
  byte bVar5;
  int iVar6;
  long lVar7;
  long *plVar8;
  undefined8 uVar9;
  char *pcVar10;
  long lVar11;
  int iVar12;
  long lVar13;
  
  lVar11 = *param_5;
  pcVar10 = *(char **)(lVar11 + 0x10);
  cVar3 = *pcVar10;
  if (cVar3 == -0x51) {
    cVar3 = pcVar10[2];
  }
  if (cVar3 == -0x50) {
    iVar6 = **(int **)(pcVar10 + 0x20);
  }
  else {
    if (cVar3 != -0x77) {
      return 1;
    }
    iVar6 = **(int **)(*(long *)(pcVar10 + 0x20) + 0x20);
  }
  iVar12 = (uint)*(ushort *)(param_3 + 0x60) - param_4;
  if (iVar12 <= iVar6) {
    iVar6 = iVar12;
  }
  if (iVar6 < 2) {
    return 1;
  }
  iVar12 = 1;
  lVar13 = (long)param_4;
LAB_00430b80:
  lVar13 = lVar13 + 1;
  lVar7 = (long)iVar12 * 0x18;
  lVar2 = *(long *)(*(long *)(lVar11 + 0x18) + 0x20);
  pcVar10 = *(char **)(*(long *)(pcVar10 + 0x20) + lVar7 + 8);
  if ((*(byte *)(*(long *)(lVar11 + 0x18) + 5) & 8) == 0) {
    uVar9 = *(undefined8 *)(lVar2 + 8 + lVar7);
  }
  else {
    uVar9 = *(undefined8 *)(lVar7 + *(long *)(lVar2 + 0x20) + 8);
  }
  if (*pcVar10 != -0x5a) {
    return iVar12;
  }
  if (*(int *)(pcVar10 + 0x2c) != param_2) {
    return iVar12;
  }
  sVar1 = *(short *)(pcVar10 + 0x30);
  if (sVar1 != *(short *)(*(long *)(param_3 + 8) + lVar13 * 2)) {
    return iVar12;
  }
  if (*(char *)(*(long *)(param_3 + 0x38) + lVar13) !=
      *(char *)(*(long *)(param_3 + 0x38) + (long)param_4)) {
    return iVar12;
  }
  bVar4 = sqlite3ExprAffinity(pcVar10);
  bVar5 = sqlite3ExprAffinity(uVar9);
  lVar11 = *(long *)(param_3 + 0x18);
  if (((char)bVar5 < 'A') || ((char)bVar4 < 'A')) {
    if ((char)bVar5 < 'A') {
      bVar5 = bVar4 | 0x40;
    }
    bVar4 = 0x44;
    if ((sVar1 < 0) || (*(short *)(lVar11 + 0x36) <= sVar1)) goto LAB_00430c69;
  }
  else if (((char)bVar5 < 'C') && ((char)bVar4 < 'C')) {
    if (sVar1 < 0) {
      return iVar12;
    }
    if (*(short *)(lVar11 + 0x36) <= sVar1) {
      return iVar12;
    }
    bVar5 = 0x41;
  }
  else {
    if (sVar1 < 0) {
      return iVar12;
    }
    if (*(short *)(lVar11 + 0x36) <= sVar1) {
      return iVar12;
    }
    bVar5 = 0x43;
  }
  bVar4 = *(byte *)((long)sVar1 * 0x10 + *(long *)(lVar11 + 8) + 9);
LAB_00430c69:
  if (bVar4 != bVar5) {
    return iVar12;
  }
  plVar8 = (long *)sqlite3BinaryCompareCollSeq(param_1,pcVar10,uVar9);
  if (plVar8 == (long *)0x0) {
    return iVar12;
  }
  lVar11 = 0;
  do {
    bVar5 = *(byte *)(*plVar8 + lVar11);
    bVar4 = *(byte *)(*(long *)(*(long *)(param_3 + 0x40) + lVar13 * 8) + lVar11);
    if (bVar5 == bVar4) {
      if (bVar5 == 0) break;
    }
    else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[bVar4]) {
      return iVar12;
    }
    lVar11 = lVar11 + 1;
  } while( true );
  iVar12 = iVar12 + 1;
  if (iVar6 == iVar12) {
    return iVar12;
  }
  lVar11 = *param_5;
  pcVar10 = *(char **)(lVar11 + 0x10);
  goto LAB_00430b80;
}

