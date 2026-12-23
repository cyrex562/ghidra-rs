
undefined1 (*) [16] FUN_1400b7140(longlong *param_1,longlong param_2,int param_3,ushort param_4)

{
  longlong *plVar1;
  longlong lVar2;
  undefined1 (*pauVar3) [16];
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  undefined1 (*pauVar7) [16];
  uint uVar8;
  undefined8 *puVar9;
  byte *pbVar10;
  ulonglong uVar11;
  ushort uVar12;
  ushort *puVar13;
  ushort uVar14;
  short sVar15;
  short sVar16;
  short sVar17;
  short sVar18;
  short sVar19;
  short sVar20;
  short sVar21;
  short sVar22;
  short sVar23;
  short sVar24;
  short sVar25;
  short sVar26;
  short sVar27;
  short sVar28;
  short sVar29;
  short sVar30;
  
  lVar5 = *param_1;
  pauVar3 = (undefined1 (*) [16])FUN_14001cfd0(lVar5,0x49);
  if (pauVar3 == (undefined1 (*) [16])0x0) {
    return (undefined1 (*) [16])0x0;
  }
  sVar15 = 0;
  sVar16 = 0;
  sVar18 = 0;
  sVar17 = 0;
  sVar19 = 0;
  sVar20 = 0;
  sVar21 = 0;
  sVar22 = 0;
  *pauVar3 = (undefined1  [16])0x0;
  pauVar3[3] = (undefined1  [16])0x0;
  pauVar3[2] = (undefined1  [16])0x0;
  pauVar3[1] = (undefined1  [16])0x0;
  *(undefined8 *)pauVar3[4] = 0;
  (*pauVar3)[0] = 0xaf;
  *(undefined2 *)(pauVar3[3] + 2) = 0xffff;
  *(undefined1 **)(*pauVar3 + 8) = pauVar3[4] + 8;
  pauVar3[4][8] = 0;
  *(undefined4 *)(pauVar3[2] + 8) = 1;
  if (((short)param_4 < 0) || (param_4 == *(ushort *)(param_2 + 0x34))) {
    *(int *)(pauVar3[2] + 0xc) = param_3;
    (*pauVar3)[1] = 0x44;
    return pauVar3;
  }
  lVar2 = *(longlong *)(param_2 + 8);
  plVar1 = (longlong *)(lVar2 + (ulonglong)param_4 * 0x18);
  if ((*(byte *)(param_2 + 0x30) & 0x20) == 0) {
    uVar14 = *(ushort *)((longlong)plVar1 + 0x12);
    uVar12 = param_4;
    goto LAB_1400b74c3;
  }
  if (param_4 == 0) {
    uVar12 = 0;
  }
  else {
    if (param_4 < 4) {
      uVar6 = 0;
      uVar12 = 0;
    }
    else {
      uVar8 = (uint)param_4;
      if (param_4 < 0x10) {
        uVar12 = 0;
        uVar11 = 0;
      }
      else {
        uVar6 = (ulonglong)(uVar8 & 0x7ff0);
        lVar4 = 0;
        sVar23 = 0;
        sVar24 = 0;
        sVar25 = 0;
        sVar26 = 0;
        sVar27 = 0;
        sVar28 = 0;
        sVar29 = 0;
        sVar30 = 0;
        do {
          sVar23 = sVar23 + ((*(ushort *)(lVar2 + 0x12 + lVar4) ^ 0xffff) >> 5 & 1);
          sVar24 = sVar24 + ((*(ushort *)(lVar2 + 0x2a + lVar4) ^ 0xffff) >> 5 & 1);
          sVar25 = sVar25 + ((*(ushort *)(lVar2 + 0x42 + lVar4) ^ 0xffff) >> 5 & 1);
          sVar26 = sVar26 + ((*(ushort *)(lVar2 + 0x5a + lVar4) ^ 0xffff) >> 5 & 1);
          sVar27 = sVar27 + ((*(ushort *)(lVar2 + 0x72 + lVar4) ^ 0xffff) >> 5 & 1);
          sVar28 = sVar28 + ((*(ushort *)(lVar2 + 0x8a + lVar4) ^ 0xffff) >> 5 & 1);
          sVar29 = sVar29 + ((*(ushort *)(lVar2 + 0xa2 + lVar4) ^ 0xffff) >> 5 & 1);
          sVar30 = sVar30 + ((*(ushort *)(lVar2 + 0xba + lVar4) ^ 0xffff) >> 5 & 1);
          sVar15 = sVar15 + ((*(ushort *)(lVar2 + 0xd2 + lVar4) ^ 0xffff) >> 5 & 1);
          sVar16 = sVar16 + ((*(ushort *)(lVar2 + 0xea + lVar4) ^ 0xffff) >> 5 & 1);
          sVar18 = sVar18 + ((*(ushort *)(lVar2 + 0x102 + lVar4) ^ 0xffff) >> 5 & 1);
          sVar17 = sVar17 + ((*(ushort *)(lVar2 + 0x11a + lVar4) ^ 0xffff) >> 5 & 1);
          sVar19 = sVar19 + ((*(ushort *)(lVar2 + 0x132 + lVar4) ^ 0xffff) >> 5 & 1);
          sVar20 = sVar20 + ((*(ushort *)(lVar2 + 0x14a + lVar4) ^ 0xffff) >> 5 & 1);
          sVar21 = sVar21 + ((*(ushort *)(lVar2 + 0x162 + lVar4) ^ 0xffff) >> 5 & 1);
          sVar22 = sVar22 + ((*(ushort *)(lVar2 + 0x17a + lVar4) ^ 0xffff) >> 5 & 1);
          lVar4 = lVar4 + 0x180;
        } while ((ulonglong)(uVar8 * 8 & 0x3ff80) * 3 != lVar4);
        uVar12 = sVar22 + sVar30 + sVar17 + sVar26 + sVar20 + sVar28 + sVar16 + sVar24 +
                 sVar21 + sVar29 + sVar18 + sVar25 + sVar19 + sVar27 + sVar15 + sVar23;
        if ((uVar8 & 0x7ff0) == uVar8) goto LAB_1400b74ab;
        uVar11 = uVar6;
        if ((param_4 & 0xc) == 0) goto LAB_1400b7479;
      }
      uVar6 = (ulonglong)(param_4 & 0x7ffc);
      sVar15 = 0;
      sVar16 = 0;
      sVar18 = 0;
      puVar13 = (ushort *)(lVar2 + uVar11 * 0x18 + 0x5a);
      lVar4 = uVar11 - uVar6;
      do {
        uVar12 = uVar12 + ((puVar13[-0x24] ^ 0xffff) >> 5 & 1);
        sVar15 = sVar15 + ((puVar13[-0x18] ^ 0xffff) >> 5 & 1);
        sVar16 = sVar16 + ((puVar13[-0xc] ^ 0xffff) >> 5 & 1);
        sVar18 = sVar18 + ((*puVar13 ^ 0xffff) >> 5 & 1);
        puVar13 = puVar13 + 0x30;
        lVar4 = lVar4 + 4;
      } while (lVar4 != 0);
      uVar12 = sVar18 + sVar15 + sVar16 + uVar12;
      if ((param_4 & 0x7ffc) == uVar8) goto LAB_1400b74ab;
    }
LAB_1400b7479:
    lVar4 = param_4 - uVar6;
    pbVar10 = (byte *)(lVar2 + uVar6 * 0x18 + 0x12);
    do {
      uVar12 = uVar12 + ((*pbVar10 & 0x20) == 0);
      pbVar10 = pbVar10 + 0x18;
      lVar4 = lVar4 + -1;
    } while (lVar4 != 0);
  }
LAB_1400b74ab:
  uVar14 = *(ushort *)((longlong)plVar1 + 0x12);
  if ((uVar14 & 0x20) != 0) {
    uVar12 = (param_4 - uVar12) + *(short *)(param_2 + 0x38);
  }
LAB_1400b74c3:
  *(int *)(pauVar3[2] + 0xc) = (short)uVar12 + param_3 + 1;
  (*pauVar3)[1] = *(undefined1 *)((longlong)plVar1 + 0xc);
  if ((uVar14 & 0x200) == 0) {
    puVar9 = (undefined8 *)**(longlong **)(lVar5 + 0x10);
    if (puVar9 == (undefined8 *)0x0) {
      return pauVar3;
    }
  }
  else {
    lVar2 = *plVar1;
    lVar4 = FUN_1400d1d60(lVar2);
    lVar5 = lVar2 + lVar4;
    if ((uVar14 & 4) != 0) {
      lVar5 = FUN_1400d1d60(lVar5 + 1);
      lVar5 = lVar4 + lVar2 + lVar5 + 1;
    }
    puVar9 = (undefined8 *)(lVar5 + 1);
  }
  uVar6 = FUN_1400d1d60((longlong)puVar9);
  uVar6 = uVar6 & 0x3fffffff;
  if ((uVar6 == 0) ||
     (pauVar7 = (undefined1 (*) [16])FUN_14001cfd0(*param_1,uVar6 + 0x49),
     pauVar7 == (undefined1 (*) [16])0x0)) {
    return pauVar3;
  }
  *pauVar7 = (undefined1  [16])0x0;
  pauVar7[3] = (undefined1  [16])0x0;
  pauVar7[2] = (undefined1  [16])0x0;
  pauVar7[1] = (undefined1  [16])0x0;
  *(undefined8 *)pauVar7[4] = 0;
  (*pauVar7)[0] = 0x70;
  *(undefined2 *)(pauVar7[3] + 2) = 0xffff;
  *(undefined1 **)(*pauVar7 + 8) = pauVar7[4] + 8;
  FUN_1400d2d90((undefined8 *)(pauVar7[4] + 8),puVar9,uVar6);
  pauVar7[4][uVar6 + 8] = 0;
  *(undefined4 *)(pauVar7[2] + 8) = 1;
  *(undefined1 (**) [16])pauVar7[1] = pauVar3;
  *(undefined4 *)(*pauVar7 + 4) = 0x1100;
  return pauVar7;
}

