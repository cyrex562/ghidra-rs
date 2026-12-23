
int * sqlite3SrcListEnlarge(long *param_1,int *param_2,uint param_3,int param_4)

{
  undefined8 *puVar1;
  int *piVar2;
  long lVar3;
  ulong uVar4;
  int iVar5;
  long lVar6;
  long lVar7;
  int *piVar8;
  ulong uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 uVar16;
  
  iVar5 = *param_2;
  if (iVar5 + param_3 <= (uint)param_2[1]) goto LAB_010c1ef0;
  if (199 < (int)(iVar5 + param_3)) {
    sqlite3ErrorMsg(param_1,"too many FROM clause terms, max: %d",200);
    return (int *)0x0;
  }
  lVar3 = *param_1;
  lVar6 = (long)iVar5 * 2 + (long)(int)param_3;
  if (199 < lVar6) {
    lVar6 = 200;
  }
  uVar4 = lVar6 * 0x70 | 8;
  if (param_2 < *(int **)(lVar3 + 0x1e8)) {
    if (param_2 < *(int **)(lVar3 + 0x1d8)) {
      if ((param_2 < *(int **)(lVar3 + 0x1e0)) || (*(ushort *)(lVar3 + 0x19e) < uVar4))
      goto LAB_010c1ed8;
    }
    else if (0x80 < uVar4) goto LAB_010c1ed8;
  }
  else {
LAB_010c1ed8:
    param_2 = (int *)dbReallocFinish(lVar3,param_2);
    if (param_2 == (int *)0x0) {
      return (int *)0x0;
    }
    iVar5 = *param_2;
  }
  param_2[1] = (int)lVar6;
LAB_010c1ef0:
  if (param_4 < iVar5) {
    lVar6 = (long)iVar5;
    piVar8 = param_2 + (long)iVar5 * 0x1c + -0x1a;
    do {
      uVar12 = *(undefined8 *)(piVar8 + 4);
      uVar11 = *(undefined8 *)(piVar8 + 10);
      uVar10 = *(undefined8 *)(piVar8 + 8);
      puVar1 = (undefined8 *)
               ((long)piVar8 +
               (-(ulong)(param_3 >> 0x1f) & 0xffffff8000000000 | (ulong)param_3 << 7) +
               (long)(int)param_3 * -0x10);
      uVar14 = *(undefined8 *)(piVar8 + 2);
      uVar13 = *(undefined8 *)piVar8;
      lVar6 = lVar6 + -1;
      puVar1[3] = *(undefined8 *)(piVar8 + 6);
      puVar1[2] = uVar12;
      puVar1[5] = uVar11;
      puVar1[4] = uVar10;
      puVar1[1] = uVar14;
      *puVar1 = uVar13;
      piVar2 = piVar8 + 0x16;
      uVar12 = *(undefined8 *)(piVar8 + 0x14);
      uVar11 = *(undefined8 *)(piVar8 + 0x1a);
      uVar10 = *(undefined8 *)(piVar8 + 0x18);
      uVar14 = *(undefined8 *)(piVar8 + 0xe);
      uVar13 = *(undefined8 *)(piVar8 + 0xc);
      uVar16 = *(undefined8 *)(piVar8 + 0x12);
      uVar15 = *(undefined8 *)(piVar8 + 0x10);
      piVar8 = piVar8 + -0x1c;
      puVar1[0xb] = *(undefined8 *)piVar2;
      puVar1[10] = uVar12;
      puVar1[0xd] = uVar11;
      puVar1[0xc] = uVar10;
      puVar1[7] = uVar14;
      puVar1[6] = uVar13;
      puVar1[9] = uVar16;
      puVar1[8] = uVar15;
    } while (param_4 < lVar6);
    iVar5 = *param_2;
  }
  lVar6 = (long)param_4;
  *param_2 = iVar5 + param_3;
  fastMemset((____u8)(param_2 + (long)param_4 * 0x1c + 2),0,(long)(int)param_3 * 0x70);
  if (0 < (int)param_3) {
    lVar7 = (long)(int)(param_4 + param_3);
    lVar3 = lVar7;
    if (lVar7 < lVar6 + 1) {
      lVar3 = lVar6 + 1;
    }
    uVar4 = lVar3 - lVar6;
    if (1 < uVar4) {
      uVar9 = uVar4 & 0xfffffffffffffffe;
      lVar6 = lVar6 + (uVar4 & 0xfffffffffffffffe);
      piVar8 = param_2 + (long)param_4 * 0x1c + 0x2e;
      do {
        uVar9 = uVar9 - 2;
        piVar8[-0x1c] = -1;
        *piVar8 = -1;
        piVar8 = piVar8 + 0x38;
      } while (uVar9 != 0);
      if (uVar4 == (uVar4 & 0xfffffffffffffffe)) {
        return param_2;
      }
    }
    lVar3 = lVar6 * 0x70 + 0x48;
    do {
      lVar6 = lVar6 + 1;
      *(undefined4 *)((long)param_2 + lVar3) = 0xffffffff;
      lVar3 = lVar3 + 0x70;
    } while (lVar6 < lVar7);
  }
  return param_2;
}

