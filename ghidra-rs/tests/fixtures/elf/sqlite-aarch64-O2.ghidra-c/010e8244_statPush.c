
void statPush(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  uint uVar1;
  long lVar2;
  ushort uVar3;
  long lVar4;
  int iVar5;
  ulong *puVar6;
  ulong uVar7;
  ulong uVar8;
  long lVar9;
  long lVar10;
  int *piVar11;
  ulong uVar12;
  undefined8 *puVar13;
  
  lVar4 = sqlite3_value_blob(*param_3);
  puVar6 = (ulong *)param_3[1];
  uVar3 = (ushort)puVar6[1];
  if ((uVar3 & 0x24) == 0) {
    if ((uVar3 >> 3 & 1) == 0) {
      if (((uVar3 & 0x12) == 0) || (puVar6[2] == 0)) {
        uVar7 = 0;
        iVar5 = *(int *)(lVar4 + 0xc);
        goto joined_r0x010e841c;
      }
      uVar7 = memIntValue(puVar6);
    }
    else {
      uVar7 = doubleToInt64(*puVar6);
    }
    iVar5 = *(int *)(lVar4 + 0xc);
  }
  else {
    uVar7 = *puVar6;
    iVar5 = *(int *)(lVar4 + 0xc);
  }
joined_r0x010e841c:
  if (iVar5 == 0) {
    if (0 < *(int *)(lVar4 + 0x14)) {
      lVar9 = *(long *)(lVar4 + 0x20);
      lVar10 = 0;
      do {
        *(undefined4 *)(lVar9 + lVar10 * 4) = 1;
        lVar10 = lVar10 + 1;
      } while (lVar10 < *(int *)(lVar4 + 0x14));
    }
    goto LAB_010e83a0;
  }
  iVar5 = (int)uVar7;
  if (0 < iVar5) {
    uVar8 = uVar7 & 0x7fffffff;
    lVar10 = *(long *)(lVar4 + 0x20);
    if (uVar8 < 8) {
      uVar12 = 0;
    }
    else {
      uVar12 = uVar7 & 0x7ffffff8;
      puVar13 = (undefined8 *)(lVar10 + 0x10);
      uVar7 = uVar7 & 0x7ffffff8;
      do {
        uVar7 = uVar7 - 8;
        puVar13[-1] = CONCAT44((int)((ulong)puVar13[-1] >> 0x20) + 1,(int)puVar13[-1] + 1);
        puVar13[-2] = CONCAT44((int)((ulong)puVar13[-2] >> 0x20) + 1,(int)puVar13[-2] + 1);
        puVar13[1] = CONCAT44((int)((ulong)puVar13[1] >> 0x20) + 1,(int)puVar13[1] + 1);
        *puVar13 = CONCAT44((int)((ulong)*puVar13 >> 0x20) + 1,(int)*puVar13 + 1);
        puVar13 = puVar13 + 4;
      } while (uVar7 != 0);
      if (uVar8 == uVar12) goto LAB_010e831c;
    }
    lVar9 = uVar8 - uVar12;
    piVar11 = (int *)(lVar10 + uVar12 * 4);
    do {
      lVar9 = lVar9 + -1;
      *piVar11 = *piVar11 + 1;
      piVar11 = piVar11 + 1;
    } while (lVar9 != 0);
  }
LAB_010e831c:
  if (iVar5 < *(int *)(lVar4 + 0x14)) {
    lVar9 = *(long *)(lVar4 + 0x20);
    lVar2 = *(long *)(lVar4 + 0x28);
    lVar10 = (long)iVar5;
    do {
      *(int *)(lVar2 + lVar10 * 4) = *(int *)(lVar2 + lVar10 * 4) + 1;
      *(undefined4 *)(lVar9 + lVar10 * 4) = 1;
      lVar10 = lVar10 + 1;
    } while (lVar10 < *(int *)(lVar4 + 0x14));
  }
LAB_010e83a0:
  iVar5 = *(int *)(lVar4 + 0x10);
  uVar1 = *(int *)(lVar4 + 0xc) + 1;
  *(uint *)(lVar4 + 0xc) = uVar1;
  if ((iVar5 != 0) && (iVar5 + iVar5 * (uint)*(byte *)(lVar4 + 0x1c) < uVar1)) {
    puVar6 = (ulong *)*param_1;
    *(byte *)(lVar4 + 0x1c) = *(byte *)(lVar4 + 0x1c) + 1;
    if ((puVar6[1] & 0x2400) != 0) {
      vdbeReleaseAndSetInt64(puVar6);
      return;
    }
    *puVar6 = (ulong)(**(int **)(lVar4 + 0x28) != 0);
    *(undefined2 *)(puVar6 + 1) = 4;
  }
  return;
}

