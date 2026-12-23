
void substrFunc(long *param_1,int param_2,long *param_3)

{
  ulong uVar1;
  ushort uVar2;
  ushort uVar3;
  ulong uVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  byte *pbVar8;
  undefined8 uVar9;
  undefined8 *puVar10;
  int *piVar11;
  ulong *puVar12;
  ulong uVar13;
  ulong uVar14;
  byte bVar15;
  byte *pbVar16;
  ulong uVar17;
  long lVar18;
  
  puVar10 = (undefined8 *)param_3[1];
  uVar2 = *(ushort *)(puVar10 + 1);
  if ((1L << ((ulong)uVar2 & 0x3f) & 0xaaaaaaaaaaaaaaaaU) != 0) {
    return;
  }
  if ((param_2 == 3) &&
     ((1L << ((ulong)*(ushort *)(param_3[2] + 8) & 0x3f) & 0xaaaaaaaaaaaaaaaaU) != 0)) {
    return;
  }
  uVar3 = *(ushort *)(*param_3 + 8);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar10[2] == 0)) {
        iVar6 = 0;
      }
      else {
        iVar6 = memIntValue(puVar10);
      }
    }
    else {
      iVar6 = doubleToInt64(*puVar10);
    }
  }
  else {
    iVar6 = (int)*puVar10;
  }
  uVar17 = 1L << (uVar3 & 0x3f) & 0x1000000010001;
  piVar11 = (int *)*param_3;
  if (uVar17 == 0) {
    if (piVar11 == (int *)0x0) {
      return;
    }
    if ((((*(ushort *)(piVar11 + 2) ^ 0xffff) & 0x202) == 0) &&
       (*(char *)((long)piVar11 + 10) == '\x01')) {
      pbVar8 = *(byte **)(piVar11 + 4);
    }
    else {
      if ((*(ushort *)(piVar11 + 2) & 1) != 0) {
        return;
      }
      pbVar8 = (byte *)valueToText(piVar11,1);
    }
    if (pbVar8 == (byte *)0x0) {
      return;
    }
    if ((iVar6 < 0) && (bVar15 = *pbVar8, bVar15 != 0)) {
      iVar7 = 0;
      pbVar16 = pbVar8;
      do {
        while (bVar15 < 0xc0) {
          pbVar16 = pbVar16 + 1;
          bVar15 = *pbVar16;
          iVar7 = iVar7 + 1;
          if (bVar15 == 0) goto LAB_010eb79c;
        }
        do {
          pbVar16 = pbVar16 + 1;
          bVar15 = *pbVar16;
        } while ((char)bVar15 < -0x40);
        iVar7 = iVar7 + 1;
      } while (bVar15 != 0);
    }
    else {
      iVar7 = 0;
    }
  }
  else {
    uVar2 = *(ushort *)(piVar11 + 2);
    if (((uVar2 >> 1 & 1) == 0) || (*(char *)((long)piVar11 + 10) != '\x01')) {
      if ((uVar2 >> 4 & 1) == 0) {
        if ((uVar2 & 1) == 0) {
          iVar7 = valueBytes(piVar11,1);
          piVar11 = (int *)*param_3;
        }
        else {
          iVar7 = 0;
        }
      }
      else {
        iVar7 = piVar11[3];
        if ((uVar2 >> 0xe & 1) != 0) {
          iVar7 = *piVar11 + iVar7;
        }
      }
    }
    else {
      iVar7 = piVar11[3];
    }
    pbVar8 = (byte *)sqlite3_value_blob(piVar11);
    if (pbVar8 == (byte *)0x0) {
      return;
    }
  }
LAB_010eb79c:
  if (param_2 == 3) {
    puVar12 = (ulong *)param_3[2];
    uVar2 = (ushort)puVar12[1];
    if ((uVar2 & 0x24) == 0) {
      if ((uVar2 >> 3 & 1) == 0) {
        if (((uVar2 & 0x12) == 0) || (puVar12[2] == 0)) {
          uVar13 = 0;
        }
        else {
          uVar13 = memIntValue(puVar12);
        }
      }
      else {
        uVar13 = doubleToInt64(*puVar12);
      }
    }
    else {
      uVar13 = *puVar12;
    }
    bVar5 = (uVar13 & 0x80000000) == 0;
    uVar14 = -(long)(int)uVar13;
    if (bVar5) {
      uVar14 = (long)(int)uVar13;
    }
    if (-1 < iVar6) goto LAB_010eb7d8;
LAB_010eb898:
    uVar13 = (long)iVar6 + (long)iVar7;
    if ((long)uVar13 < 0) {
      uVar14 = uVar14 + uVar13;
      uVar13 = 0;
      uVar14 = uVar14 & ((long)uVar14 >> 0x3f ^ 0xffffffffffffffffU);
    }
  }
  else {
    bVar5 = true;
    uVar14 = (ulong)*(int *)(*(long *)(*param_1 + 0x28) + 0x88);
    if (iVar6 < 0) goto LAB_010eb898;
LAB_010eb7d8:
    if (iVar6 == 0) {
      uVar13 = 0;
      uVar14 = uVar14 - (0 < (long)uVar14);
    }
    else {
      uVar13 = (long)iVar6 - 1;
    }
  }
  uVar4 = uVar13 - uVar14;
  uVar1 = uVar13;
  if (-1 < (long)uVar4) {
    uVar1 = uVar14;
  }
  if (!bVar5) {
    uVar13 = uVar4 & ((long)uVar4 >> 0x3f ^ 0xffffffffffffffffU);
    uVar14 = uVar1;
  }
  if (uVar17 == 0) {
    bVar15 = *pbVar8;
    if (bVar15 != 0) {
      for (; uVar13 != 0; uVar13 = uVar13 - 1) {
        if (bVar15 < 0xc0) {
          pbVar8 = pbVar8 + 1;
          bVar15 = *pbVar8;
        }
        else {
          do {
            pbVar8 = pbVar8 + 1;
            bVar15 = *pbVar8;
          } while ((char)bVar15 < -0x40);
        }
        if (bVar15 == 0) break;
      }
    }
    pbVar16 = pbVar8;
    if ((bVar15 != 0) && (uVar14 != 0)) {
      do {
        if (bVar15 < 0xc0) {
          pbVar16 = pbVar16 + 1;
          bVar15 = *pbVar16;
        }
        else {
          do {
            pbVar16 = pbVar16 + 1;
            bVar15 = *pbVar16;
          } while ((char)bVar15 < -0x40);
        }
      } while ((bVar15 != 0) && (uVar14 = uVar14 - 1, uVar14 != 0));
    }
    uVar17 = (long)pbVar16 - (long)pbVar8;
    if (uVar17 >> 0x1f == 0) {
      uVar9 = 1;
      goto LAB_010eb9a4;
    }
  }
  else {
    uVar17 = (long)iVar7 - uVar13;
    uVar17 = uVar17 & ((long)uVar17 >> 0x3f ^ 0xffffffffffffffffU);
    if ((long)(uVar14 + uVar13) <= (long)iVar7) {
      uVar17 = uVar14;
    }
    if (uVar17 >> 0x1f == 0) {
      pbVar8 = pbVar8 + uVar13;
      uVar9 = 0;
LAB_010eb9a4:
      setResultStrOrError(param_1,pbVar8,uVar17,uVar9,0xffffffffffffffff);
      return;
    }
  }
  lVar18 = *param_1;
  *(undefined4 *)((long)param_1 + 0x24) = 0x12;
  if (*(long *)(lVar18 + 0x28) == 0) {
    bVar5 = false;
  }
  else {
    bVar5 = *(int *)(*(long *)(lVar18 + 0x28) + 0x88) < 0x16;
  }
  if (((*(ushort *)(lVar18 + 8) & 0x2400) != 0) || (*(int *)(lVar18 + 0x20) != 0)) {
    vdbeMemClear(lVar18);
  }
  *(undefined8 *)(lVar18 + 0x30) = 0;
  *(char **)(lVar18 + 0x10) = "string or blob too big";
  *(undefined4 *)(lVar18 + 0xc) = 0x16;
  *(undefined2 *)(lVar18 + 8) = 0xa02;
  *(undefined1 *)(lVar18 + 10) = 1;
  if (((bVar5) && (*(long *)(lVar18 + 0x28) != 0)) &&
     (lVar18 = *(long *)(*(long *)(lVar18 + 0x28) + 0x158), lVar18 != 0)) {
    *(undefined4 *)(lVar18 + 0x18) = 0x12;
    *(int *)(lVar18 + 0x30) = *(int *)(lVar18 + 0x30) + 1;
  }
  return;
}

