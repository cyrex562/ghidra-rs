
int * sqlite3WithAdd(long *param_1,int *param_2,long *param_3)

{
  ulong uVar1;
  byte bVar2;
  int iVar3;
  int *piVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  
  if (param_3 == (long *)0x0) {
    return param_2;
  }
  lVar6 = *param_1;
  if ((param_2 == (int *)0x0) || (lVar7 = *param_3, lVar7 == 0)) {
    if (param_2 != (int *)0x0) {
      iVar3 = *param_2;
      goto LAB_0109e454;
    }
    if (lVar6 == 0) {
      piVar4 = (int *)sqlite3Malloc(0x40);
    }
    else {
      piVar4 = (int *)sqlite3DbMallocRawNN(lVar6,0x40);
    }
    if (piVar4 != (int *)0x0) {
      piVar4[2] = 0;
      piVar4[3] = 0;
      piVar4[0] = 0;
      piVar4[1] = 0;
      piVar4[6] = 0;
      piVar4[7] = 0;
      piVar4[4] = 0;
      piVar4[5] = 0;
      piVar4[10] = 0;
      piVar4[0xb] = 0;
      piVar4[8] = 0;
      piVar4[9] = 0;
      piVar4[0xe] = 0;
      piVar4[0xf] = 0;
      piVar4[0xc] = 0;
      piVar4[0xd] = 0;
    }
    goto LAB_0109e4b4;
  }
  iVar3 = *param_2;
  if (0 < iVar3) {
    lVar8 = 0;
LAB_0109e3fc:
    lVar5 = 0;
    do {
      bVar2 = *(byte *)(lVar7 + lVar5);
      if (bVar2 == *(byte *)(*(long *)(param_2 + lVar8 * 0xc + 4) + lVar5)) {
        if (bVar2 == 0) goto code_r0x0109e434;
      }
      else if (sqlite3UpperToLower[bVar2] !=
               sqlite3UpperToLower[*(byte *)(*(long *)(param_2 + lVar8 * 0xc + 4) + lVar5)])
      goto LAB_0109e3f0;
      lVar5 = lVar5 + 1;
    } while( true );
  }
LAB_0109e454:
  uVar1 = (long)iVar3 * 0x30 + 0x40;
  if (param_2 < *(int **)(lVar6 + 0x1e8)) {
    piVar4 = param_2;
    if (param_2 < *(int **)(lVar6 + 0x1d8)) {
      if ((param_2 < *(int **)(lVar6 + 0x1e0)) || (*(ushort *)(lVar6 + 0x19e) < uVar1))
      goto LAB_0109e4a4;
    }
    else if (0x80 < uVar1) goto LAB_0109e4a4;
  }
  else {
LAB_0109e4a4:
    piVar4 = (int *)dbReallocFinish(lVar6,param_2);
  }
LAB_0109e4b4:
  if (*(char *)(lVar6 + 99) != '\0') {
    cteClear(lVar6,param_3);
    if (*(long *)(lVar6 + 0x2f8) != 0) {
      measureAllocationSize(lVar6,param_3);
      return param_2;
    }
    if (param_3 < *(long **)(lVar6 + 0x1e8)) {
      if (*(long **)(lVar6 + 0x1d8) <= param_3) {
        lVar7 = *(long *)(lVar6 + 0x1d0);
        *(long **)(lVar6 + 0x1d0) = param_3;
        *param_3 = lVar7;
        return param_2;
      }
      if (*(long **)(lVar6 + 0x1e0) <= param_3) {
        lVar7 = *(long *)(lVar6 + 0x1c0);
        *(long **)(lVar6 + 0x1c0) = param_3;
        *param_3 = lVar7;
        return param_2;
      }
    }
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(param_3);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_3);
    return param_2;
  }
  iVar3 = *piVar4;
  *piVar4 = iVar3 + 1;
  lVar9 = param_3[3];
  lVar5 = param_3[2];
  lVar8 = param_3[5];
  lVar7 = param_3[4];
  lVar10 = *param_3;
  *(long *)(piVar4 + (long)iVar3 * 0xc + 6) = param_3[1];
  *(long *)(piVar4 + (long)iVar3 * 0xc + 4) = lVar10;
  *(long *)(piVar4 + (long)iVar3 * 0xc + 10) = lVar9;
  *(long *)(piVar4 + (long)iVar3 * 0xc + 8) = lVar5;
  *(long *)(piVar4 + (long)iVar3 * 0xc + 0xe) = lVar8;
  *(long *)(piVar4 + (long)iVar3 * 0xc + 0xc) = lVar7;
  if (*(long *)(lVar6 + 0x2f8) != 0) {
    measureAllocationSize(lVar6,param_3);
    return piVar4;
  }
  if (param_3 < *(long **)(lVar6 + 0x1e8)) {
    if (param_3 < *(long **)(lVar6 + 0x1d8)) {
      if (param_3 < *(long **)(lVar6 + 0x1e0)) goto LAB_0109e5d0;
      lVar7 = *(long *)(lVar6 + 0x1c0);
      *(long **)(lVar6 + 0x1c0) = param_3;
    }
    else {
      lVar7 = *(long *)(lVar6 + 0x1d0);
      *(long **)(lVar6 + 0x1d0) = param_3;
    }
    *param_3 = lVar7;
  }
  else {
LAB_0109e5d0:
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(param_3);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_3);
  }
  return piVar4;
code_r0x0109e434:
  sqlite3ErrorMsg(param_1,"duplicate WITH table name: %s",lVar7);
  iVar3 = *param_2;
LAB_0109e3f0:
  lVar8 = lVar8 + 1;
  if (iVar3 <= lVar8) goto LAB_0109e454;
  goto LAB_0109e3fc;
}

