
void FUN_14005e700(ulonglong *param_1,undefined8 *param_2)

{
  short sVar1;
  ushort uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  byte *pbVar6;
  undefined8 *puVar7;
  longlong lVar8;
  longlong lVar9;
  byte bVar10;
  ulonglong uVar11;
  longlong lVar12;
  int iVar13;
  byte bVar14;
  longlong lVar15;
  
  uVar3 = param_1[0x27];
  if (uVar3 == 0) {
    return;
  }
  if (1 < *(byte *)((longlong)param_1 + 0x10c)) {
    return;
  }
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  puVar7 = (undefined8 *)*param_2;
  if (puVar7 == (undefined8 *)0x0) {
    return;
  }
  sVar1 = *(short *)(uVar3 + 0x36);
  uVar4 = *param_1;
  uVar11 = (ulonglong)*(uint *)(param_2 + 1);
  pbVar6 = (byte *)FUN_14001cfd0(uVar4,uVar11 + 1);
  if (pbVar6 == (byte *)0x0) {
    return;
  }
  FUN_1400d2d90((undefined8 *)pbVar6,puVar7,uVar11);
  pbVar6[uVar11] = 0;
  bVar14 = *pbVar6;
  if ((char)(&DAT_1400fd560)[bVar14] < '\0') {
    bVar10 = 0x5d;
    if (bVar14 != 0x5b) {
      bVar10 = bVar14;
    }
    iVar13 = 1;
    uVar11 = 0;
    do {
      bVar14 = pbVar6[iVar13];
      if (pbVar6[iVar13] == bVar10) {
        if (pbVar6[(longlong)iVar13 + 1] != bVar10) goto LAB_14005e7dc;
        iVar13 = iVar13 + 1;
        bVar14 = bVar10;
      }
      pbVar6[uVar11] = bVar14;
      uVar11 = uVar11 + 1;
      iVar13 = iVar13 + 1;
    } while( true );
  }
LAB_14005e7e2:
  uVar11 = *param_1;
  bVar14 = *(byte *)(uVar11 + 0x60);
  bVar10 = *(byte *)(uVar11 + 0xc5);
  puVar7 = (undefined8 *)FUN_14004dff0(uVar11,(ulonglong)bVar14,pbVar6,(uint)bVar10);
  if (bVar10 == 0) {
    if ((puVar7 == (undefined8 *)0x0) || (puVar7[3] == 0)) {
      puVar7 = FUN_1400561a0(param_1,(ulonglong)bVar14,puVar7,pbVar6);
      goto LAB_14005e826;
    }
LAB_14005e82f:
    lVar15 = (longlong)sVar1 + -1;
    FUN_140089a80(uVar4,(undefined8 *)(lVar15 * 0x18 + *(longlong *)(uVar3 + 8)),
                  (undefined8 *)pbVar6);
    lVar12 = *(longlong *)(uVar3 + 0x10);
    if (lVar12 != 0) {
      do {
        if ((int)lVar15 == (int)**(short **)(lVar12 + 8)) {
          uVar2 = *(ushort *)(*(longlong *)(uVar3 + 8) + 0x12 + lVar15 * 0x18);
          if ((uVar2 & 0x200) == 0) {
            lVar9 = 0;
          }
          else {
            lVar5 = *(longlong *)(*(longlong *)(uVar3 + 8) + lVar15 * 0x18);
            lVar8 = FUN_1400d1d60(lVar5);
            lVar9 = lVar5 + lVar8;
            if ((uVar2 & 4) != 0) {
              lVar9 = FUN_1400d1d60(lVar9 + 1);
              lVar9 = lVar8 + lVar5 + lVar9 + 1;
            }
            lVar9 = lVar9 + 1;
          }
          **(longlong **)(lVar12 + 0x40) = lVar9;
        }
        lVar12 = *(longlong *)(lVar12 + 0x28);
      } while (lVar12 != 0);
    }
  }
  else {
LAB_14005e826:
    if (puVar7 != (undefined8 *)0x0) goto LAB_14005e82f;
  }
  if (uVar4 != 0) {
    if (*(longlong *)(uVar4 + 0x300) != 0) {
      FUN_14001cf80(uVar4,(ulonglong)pbVar6);
      return;
    }
    if (pbVar6 < *(byte **)(uVar4 + 0x1f0)) {
      if (pbVar6 < *(byte **)(uVar4 + 0x1e0)) {
        if (pbVar6 < *(byte **)(uVar4 + 0x1e8)) goto LAB_14005e928;
        *(undefined8 *)pbVar6 = *(undefined8 *)(uVar4 + 0x1c8);
        *(byte **)(uVar4 + 0x1c8) = pbVar6;
      }
      else {
        *(undefined8 *)pbVar6 = *(undefined8 *)(uVar4 + 0x1d8);
        *(byte **)(uVar4 + 0x1d8) = pbVar6;
      }
      return;
    }
  }
LAB_14005e928:
  if (DAT_14011ca28 != 0) {
    iVar13 = (*DAT_14011ca60)(pbVar6);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar13;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014005e95e. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(pbVar6);
  return;
LAB_14005e7dc:
  pbVar6[uVar11 & 0xffffffff] = 0;
  goto LAB_14005e7e2;
}

