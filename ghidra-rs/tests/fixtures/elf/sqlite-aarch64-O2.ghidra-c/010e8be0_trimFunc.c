
void trimFunc(long param_1,int param_2,long *param_3)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  c_int cVar5;
  int iVar6;
  int *piVar7;
  undefined **ppuVar8;
  long lVar9;
  byte *pbVar10;
  byte bVar11;
  u8 *vl;
  undefined **ppuVar12;
  uint uVar13;
  byte *pbVar14;
  ulong uVar15;
  undefined **ppuVar16;
  ulong uVar17;
  undefined **ppuVar18;
  
  lVar9 = *param_3;
  uVar3 = *(ushort *)(lVar9 + 8);
  if ((1L << ((ulong)uVar3 & 0x3f) & 0xaaaaaaaaaaaaaaaaU) != 0) {
    return;
  }
  if ((((uVar3 ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar9 + 10) == '\x01')) {
    vl = *(u8 **)(lVar9 + 0x10);
  }
  else {
    if ((uVar3 & 1) != 0) {
      return;
    }
    vl = (u8 *)valueToText(lVar9,1);
  }
  if (vl == (u8 *)0x0) {
    return;
  }
  piVar7 = (int *)*param_3;
  uVar3 = *(ushort *)(piVar7 + 2);
  if (((uVar3 >> 1 & 1) == 0) || (*(char *)((long)piVar7 + 10) != '\x01')) {
    if ((uVar3 >> 4 & 1) != 0) {
      uVar4 = piVar7[3];
      if ((uVar3 >> 0xe & 1) != 0) {
        uVar4 = *piVar7 + uVar4;
      }
      goto joined_r0x010e8cf4;
    }
    if ((uVar3 & 1) == 0) {
      uVar4 = valueBytes(piVar7,1);
      goto joined_r0x010e8cf4;
    }
    uVar4 = 0;
    if (param_2 != 1) goto LAB_010e8ca8;
LAB_010e8d14:
    ppuVar18 = (undefined **)&trimFunc_lenOne;
    ppuVar8 = &trimFunc_azOne;
    uVar17 = 1;
  }
  else {
    uVar4 = piVar7[3];
joined_r0x010e8cf4:
    if (param_2 == 1) goto LAB_010e8d14;
LAB_010e8ca8:
    lVar9 = param_3[1];
    if (lVar9 == 0) {
      return;
    }
    if ((((*(ushort *)(lVar9 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar9 + 10) == '\x01')) {
      pbVar14 = *(byte **)(lVar9 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar9 + 8) & 1) != 0) {
        return;
      }
      pbVar14 = (byte *)valueToText(lVar9,1);
    }
    if (pbVar14 == (byte *)0x0) {
      return;
    }
    bVar11 = *pbVar14;
    if (bVar11 == 0) goto LAB_010e8e44;
    uVar17 = 0;
    pbVar10 = pbVar14;
    do {
      while (bVar11 < 0xc0) {
        pbVar10 = pbVar10 + 1;
        bVar11 = *pbVar10;
        uVar17 = (ulong)((int)uVar17 + 1);
        if (bVar11 == 0) goto LAB_010e8ecc;
      }
      do {
        pbVar10 = pbVar10 + 1;
        bVar11 = *pbVar10;
      } while ((char)bVar11 < -0x40);
      uVar17 = (ulong)((int)uVar17 + 1);
    } while (bVar11 != 0);
LAB_010e8ecc:
    ppuVar8 = (undefined **)contextMalloc(param_1,uVar17 * 0xc);
    if (ppuVar8 == (undefined **)0x0) {
      return;
    }
    if (*pbVar14 == 0) goto LAB_010e8e44;
    ppuVar18 = ppuVar8 + uVar17;
    uVar17 = 0;
    do {
      ppuVar8[uVar17] = pbVar14;
      pbVar10 = pbVar14 + 1;
      if (0xbf < *pbVar14) {
        pbVar10 = pbVar14;
        do {
          pbVar10 = pbVar10 + 1;
        } while ((char)*pbVar10 < -0x40);
      }
      *(int *)((long)ppuVar18 + uVar17 * 4) = (int)pbVar10 - (int)pbVar14;
      uVar17 = uVar17 + 1;
      pbVar14 = pbVar10;
    } while (*pbVar10 != 0);
    uVar17 = uVar17 & 0xffffffff;
  }
  uVar1 = *(uint *)(*(long *)(param_1 + 8) + 8);
  if (((uVar1 & 1) == 0) || (uVar4 == 0)) {
LAB_010e8d94:
    if (((uVar1 >> 1 & 1) != 0) && (uVar4 != 0)) {
LAB_010e8d9c:
      uVar15 = uVar17;
      ppuVar16 = ppuVar18;
      ppuVar12 = ppuVar8;
      do {
        uVar1 = *(uint *)ppuVar16;
        if (uVar1 <= uVar4) {
          uVar2 = uVar4 - uVar1;
          cVar5 = bcmp(vl + uVar2,*ppuVar12,(ulong)uVar1);
          if (cVar5 == 0) goto code_r0x010e8dd8;
        }
        uVar15 = uVar15 - 1;
        ppuVar12 = ppuVar12 + 1;
        ppuVar16 = (undefined **)((long)ppuVar16 + 4);
        if (uVar15 == 0) break;
      } while( true );
    }
    uVar13 = uVar4;
  }
  else {
    do {
      ppuVar12 = ppuVar8;
      uVar15 = uVar17;
      ppuVar16 = ppuVar18;
      while( true ) {
        uVar2 = *(uint *)ppuVar16;
        if ((uVar2 <= uVar4) && (cVar5 = bcmp(vl,*ppuVar12,(ulong)uVar2), cVar5 == 0)) break;
        uVar15 = uVar15 - 1;
        ppuVar12 = ppuVar12 + 1;
        ppuVar16 = (undefined **)((long)ppuVar16 + 4);
        if (uVar15 == 0) goto LAB_010e8d94;
      }
      uVar13 = 0;
      uVar4 = uVar4 - uVar2;
      vl = vl + uVar2;
    } while (uVar4 != 0);
  }
LAB_010e8df0:
  uVar4 = uVar13;
  if (param_2 != 1) {
    if (sqlite3Config != 0) {
      iVar6 = (*DAT_01118580)(ppuVar8);
      sqlite3Stat = sqlite3Stat - iVar6;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(ppuVar8);
  }
LAB_010e8e44:
  setResultStrOrError(param_1,vl,uVar4,1,0xffffffffffffffff);
  return;
code_r0x010e8dd8:
  uVar4 = uVar2;
  if (uVar2 == 0) goto code_r0x010e8de4;
  goto LAB_010e8d9c;
code_r0x010e8de4:
  uVar13 = 0;
  goto LAB_010e8df0;
}

