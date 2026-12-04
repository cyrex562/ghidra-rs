
undefined8 FUN_1400563c0(longlong *param_1,uint *param_2,uint *param_3)

{
  longlong lVar1;
  undefined8 *puVar2;
  byte bVar3;
  byte bVar4;
  char cVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  byte *pbVar9;
  uint uVar10;
  longlong lVar11;
  longlong lVar12;
  uint *puVar13;
  int iVar14;
  longlong lVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  byte *pbVar18;
  byte *pbVar19;
  uint *puVar20;
  uint *puVar21;
  byte *pbVar22;
  ulonglong uVar23;
  int iVar24;
  ulonglong uVar25;
  uint uVar26;
  uint *puVar27;
  longlong lVar28;
  byte *pbVar29;
  int local_54;
  int local_44;
  
  lVar11 = (longlong)((int)*param_2 >> 5);
  uVar26 = *param_2 & 0x1f;
  uVar17 = (ulonglong)(uVar26 != 0);
  lVar1 = uVar17 * 4 + lVar11 * 4;
  puVar20 = param_3 + lVar11 + (uVar17 - 1);
  param_3[lVar11 + (uVar17 - 1)] = 0;
  pbVar18 = (byte *)(*param_1 + -1);
  do {
    pbVar29 = pbVar18;
    pbVar18 = pbVar29 + 1;
  } while ((byte)(pbVar29[2] - 1) < 0x20);
  if ((pbVar29[2] == 0x30) && ((pbVar29[3] | 0x20) == 0x78)) {
    if (0x20 < pbVar29[4]) {
      pbVar18 = pbVar29 + 3;
    }
  }
  local_44 = 0;
  lVar28 = -4;
  local_54 = 0;
  iVar14 = 0;
  puVar21 = puVar20;
LAB_140056496:
  do {
    puVar13 = (uint *)((longlong)param_3 + lVar28 + lVar1);
LAB_14005649a:
    pbVar29 = pbVar18 + 2;
    pbVar9 = pbVar18 + 4;
    pbVar19 = pbVar18;
    iVar24 = iVar14;
    do {
      pbVar22 = pbVar9;
      bVar3 = pbVar19[1];
      uVar16 = (ulonglong)bVar3;
      cVar5 = (char)iVar24;
      if (uVar16 == 0) goto LAB_14005668f;
      pbVar18 = pbVar19 + 1;
      bVar4 = (&DAT_140072120)[uVar16];
      if (bVar4 != 0) goto LAB_140056560;
      if (0x20 < bVar3) {
        if (bVar3 != 0x29 || local_44 == 0) goto LAB_140056670;
        *param_1 = (longlong)(pbVar19 + 2);
        goto LAB_140056699;
      }
      if (local_44 <= local_54) goto LAB_1400565e0;
      if ((puVar13 < puVar21) && (iVar24 < 8)) {
        uVar10 = *puVar13;
        puVar27 = puVar13;
        do {
          *puVar27 = puVar27[1] << (cVar5 * '\x04' & 0x1fU) | uVar10;
          uVar10 = puVar27[1] >> (cVar5 * -4 + 0x20U & 0x1f);
          puVar27[1] = uVar10;
          puVar27 = puVar27 + 1;
        } while (puVar27 < puVar21);
      }
      pbVar29 = pbVar29 + 1;
      iVar24 = 8;
      pbVar9 = pbVar22 + 1;
      pbVar19 = pbVar18;
    } while (lVar28 <= -lVar1);
    puVar21 = (uint *)((longlong)param_3 + lVar28 + lVar1 + -4);
    *(undefined4 *)((longlong)param_3 + lVar28 + lVar1 + -4) = 0;
    lVar28 = lVar28 + -4;
    iVar14 = 0;
    local_54 = local_44;
LAB_1400565e0:
    while (bVar3 = pbVar22[-2], bVar3 < 0x21) {
      pbVar22 = pbVar22 + 1;
      if (bVar3 == 0) {
        return 4;
      }
    }
    pbVar18 = pbVar22 + -3;
    if ((bVar3 == 0x30) && ((pbVar22[-1] | 0x20) == 0x78)) {
      if (0x20 < *pbVar22) {
        pbVar18 = pbVar22 + -1;
      }
    }
  } while( true );
LAB_140056560:
  local_44 = local_44 + 1;
  iVar14 = iVar24 + 1;
  if (iVar24 < 8) {
    uVar10 = *puVar13 << 4;
    goto LAB_14005663a;
  }
  if (-lVar1 < lVar28) goto code_r0x00014005657b;
  goto LAB_14005649a;
code_r0x00014005657b:
  *(undefined4 *)((longlong)param_3 + lVar28 + lVar1 + -4) = 0;
  lVar28 = lVar28 + -4;
  iVar14 = 1;
  uVar10 = 0;
LAB_14005663a:
  *(uint *)((longlong)param_3 + lVar28 + lVar1) = bVar4 & 0xf | uVar10;
  goto LAB_140056496;
LAB_140056670:
  while ((int)uVar16 != 0x29) {
    bVar3 = *pbVar29;
    uVar16 = (ulonglong)(uint)(int)(char)bVar3;
    pbVar29 = pbVar29 + 1;
    if ((int)(char)bVar3 == 0) {
      return 4;
    }
  }
  *param_1 = (longlong)pbVar29;
LAB_14005668f:
  if (local_44 == 0) {
    return 4;
  }
LAB_140056699:
  if ((puVar13 < puVar21) && (iVar24 < 8)) {
    uVar10 = *puVar13;
    do {
      *puVar13 = puVar13[1] << (cVar5 * '\x04' & 0x1fU) | uVar10;
      uVar10 = puVar13[1] >> (cVar5 * -4 + 0x20U & 0x1f);
      puVar13[1] = uVar10;
      puVar13 = puVar13 + 1;
    } while (puVar13 < puVar21);
  }
  lVar12 = lVar28 + lVar1;
  if (lVar12 == 0 || SCARRY8(lVar28,lVar1) != lVar12 < 0) {
    uVar10 = *puVar20;
    if (uVar26 != 0) {
      uVar10 = (uVar10 << (-(char)uVar26 & 0x1fU)) >> (-(char)uVar26 & 0x1fU);
      *puVar20 = uVar10;
    }
    goto joined_r0x000140056858;
  }
  lVar15 = -7;
  if (-7 < lVar28) {
    lVar15 = lVar28;
  }
  uVar16 = (lVar15 - lVar28) + 3;
  puVar21 = param_3;
  if ((uVar16 < 0x2c) || ((((ulonglong)(uVar26 == 0) * 4 + -4) - lVar28) + lVar11 * -4 < 0x20)) {
LAB_1400567bb:
    lVar28 = lVar28 + -4;
    do {
      *puVar21 = *(uint *)((longlong)param_3 + lVar28 + lVar1 + 4);
      puVar21 = puVar21 + 1;
      lVar28 = lVar28 + 4;
    } while (lVar28 < -7);
  }
  else {
    uVar25 = (uVar16 >> 2) + 1;
    uVar23 = uVar25 & 0xfffffffffffffff8;
    lVar28 = lVar28 + uVar23 * 4;
    puVar21 = param_3 + uVar23;
    puVar13 = param_3 + 4;
    uVar16 = uVar23;
    do {
      puVar2 = (undefined8 *)((longlong)puVar13 + lVar12 + -0x10);
      uVar6 = puVar2[1];
      uVar7 = *(undefined8 *)((longlong)puVar13 + lVar12);
      uVar8 = ((undefined8 *)((longlong)puVar13 + lVar12))[1];
      *(undefined8 *)(puVar13 + -4) = *puVar2;
      *(undefined8 *)(puVar13 + -2) = uVar6;
      *(undefined8 *)puVar13 = uVar7;
      *(undefined8 *)(puVar13 + 2) = uVar8;
      puVar13 = puVar13 + 8;
      uVar16 = uVar16 - 8;
    } while (uVar16 != 0);
    if (uVar25 != uVar23) goto LAB_1400567bb;
  }
  puVar13 = (uint *)((longlong)puVar21 + 3U);
  if ((uint *)((longlong)puVar21 + 3U) < param_3 + uVar17 + lVar11 + -1) {
    puVar13 = param_3 + uVar17 + lVar11 + -1;
  }
  if ((ulonglong)((longlong)puVar13 - (longlong)puVar21) < 0x1c) {
    puVar13 = puVar21;
LAB_140056840:
    do {
      *puVar13 = 0;
      puVar13 = puVar13 + 1;
    } while (puVar13 <= puVar20);
  }
  else {
    uVar17 = ((ulonglong)((longlong)puVar13 - (longlong)puVar21) >> 2) + 1;
    uVar16 = uVar17 & 0xfffffffffffffff8;
    puVar13 = puVar21 + uVar16;
    uVar25 = 0;
    do {
      puVar27 = puVar21 + uVar25;
      puVar27[0] = 0;
      puVar27[1] = 0;
      puVar27[2] = 0;
      puVar27[3] = 0;
      puVar27 = puVar21 + uVar25 + 4;
      puVar27[0] = 0;
      puVar27[1] = 0;
      puVar27[2] = 0;
      puVar27[3] = 0;
      uVar25 = uVar25 + 8;
    } while (uVar16 != uVar25);
    if (uVar17 != uVar16) goto LAB_140056840;
  }
  uVar10 = *puVar20;
joined_r0x000140056858:
  while( true ) {
    if (uVar10 != 0) {
      return 5;
    }
    if (lVar1 == 4) break;
    uVar10 = *(uint *)((longlong)param_3 + lVar1 + -8);
    lVar1 = lVar1 + -4;
  }
  *param_3 = 1;
  return 5;
}

