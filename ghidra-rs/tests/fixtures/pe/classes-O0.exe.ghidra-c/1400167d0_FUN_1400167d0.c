
void FUN_1400167d0(undefined8 *param_1,int *param_2,longlong param_3,int *param_4)

{
  int *piVar1;
  int iVar2;
  int iVar3;
  undefined4 uVar4;
  short sVar5;
  longlong lVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  byte bVar11;
  byte bVar12;
  ushort uVar13;
  undefined8 *puVar14;
  ulonglong uVar15;
  uint uVar16;
  longlong lVar17;
  uint uVar18;
  byte bVar19;
  ulonglong uVar20;
  longlong lVar21;
  longlong lVar22;
  uint uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  longlong lVar26;
  longlong lVar27;
  bool bVar28;
  ulonglong auStack_444 [128];
  
  uVar8 = FUN_140012df0();
  lVar6 = -uVar8;
  uVar8 = *(ulonglong *)((longlong)auStack_444 + lVar6 + 0x44ac);
  if (uVar8 == 0) {
    uVar7 = 1;
  }
  else {
    uVar13 = (short)(((int)uVar8 + 7U & 0x1fff8) >> 3) - 1;
    sVar5 = 0xf;
    if (uVar13 != 0) {
      for (; uVar13 >> sVar5 == 0; sVar5 = sVar5 + -1) {
      }
    }
    uVar18 = 1 << (0x10 - ((byte)sVar5 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 0x10;
    if (uVar18 < 0x10) {
      uVar7 = uVar18;
    }
  }
  uVar18 = -uVar7 & ((ushort)(((short)((uVar8 & 0xffff) >> 3) + 1) - (ushort)((uVar8 & 7) == 0)) +
                    uVar7) - 1;
  uVar7 = uVar18 & 0xffff;
  uVar9 = (ulonglong)uVar7;
  uVar23 = uVar7 >> 2;
  uVar8 = (ulonglong)uVar23;
  iVar2 = param_2[uVar8 - 1];
  iVar3 = *(int *)(param_3 + -4 + uVar8 * 4);
  if ((iVar2 < 0) && ((short)uVar18 != 0)) {
    if (uVar7 == 4) {
      uVar18 = 1;
      uVar24 = 0;
    }
    else {
      uVar18 = 1;
      uVar24 = 0;
      do {
        uVar16 = param_2[uVar24];
        param_4[uVar24] = uVar18 + ~uVar16;
        uVar16 = (uint)CARRY4(uVar18,~uVar16);
        uVar18 = (uint)CARRY4(~param_2[uVar24 + 1],uVar16);
        param_4[uVar24 + 1] = ~param_2[uVar24 + 1] + uVar16;
        uVar24 = uVar24 + 2;
      } while ((uVar23 & 0x1ffe) != uVar24);
      if ((uVar23 & 1) == 0) goto LAB_1400168e7;
    }
    param_4[uVar24] = uVar18 + ~param_2[uVar24];
  }
LAB_1400168e7:
  *(int *)((longlong)auStack_444 + lVar6 + 0x4420) = iVar3;
  if (iVar3 < 0) {
    lVar21 = (longlong)param_4 + uVar9;
    if (uVar9 == 0) {
      if (iVar2 < 0) {
        param_2 = param_4;
      }
      param_3 = lVar21;
      goto LAB_140016a00;
    }
    if (uVar7 == 4) {
      bVar28 = true;
      uVar24 = 0;
LAB_140016987:
      *(uint *)(lVar21 + uVar24 * 4) = (uint)bVar28 + ~*(uint *)(param_3 + uVar24 * 4);
    }
    else {
      bVar28 = true;
      uVar24 = 0;
      do {
        uVar7 = ~*(uint *)(param_3 + uVar24 * 4);
        *(uint *)((longlong)param_4 + uVar24 * 4 + uVar9) = bVar28 + uVar7;
        uVar18 = ~*(uint *)(param_3 + 4 + uVar24 * 4);
        uVar7 = (uint)CARRY4((uint)bVar28,uVar7);
        bVar28 = CARRY4(uVar18,uVar7);
        *(uint *)((longlong)param_4 + uVar24 * 4 + uVar9 + 4) = uVar18 + uVar7;
        uVar24 = uVar24 + 2;
      } while ((uVar23 & 0x1ffe) != uVar24);
      if ((uVar23 & 1) != 0) goto LAB_140016987;
    }
    if (iVar2 < 0) {
      param_2 = param_4;
    }
  }
  else {
    if (iVar2 < 0) {
      param_2 = param_4;
    }
    lVar21 = param_3;
    if (uVar9 == 0) goto LAB_140016a00;
  }
  uVar7 = (uint)(uVar9 - 4);
  puVar14 = param_1;
  if ((~uVar7 & 0x1c) != 0) {
    uVar24 = (ulonglong)(((uint)(uVar9 - 4 >> 2) & 0x3fffffff) + 1 & 7);
    do {
      *(undefined4 *)puVar14 = 0;
      puVar14 = (undefined8 *)((longlong)puVar14 + 4);
      uVar24 = uVar24 - 1;
    } while (uVar24 != 0);
  }
  param_3 = lVar21;
  if (0x1b < uVar7) {
    do {
      *puVar14 = 0;
      puVar14[1] = 0;
      puVar14[2] = 0;
      puVar14[3] = 0;
      puVar14 = puVar14 + 4;
    } while (puVar14 != (undefined8 *)(uVar9 + (longlong)param_1));
  }
LAB_140016a00:
  *(int *)((longlong)auStack_444 + lVar6 + 0x441c) = iVar2;
  *(ulonglong *)((longlong)auStack_444 + lVar6 + 0x4414) = uVar8 - 1;
  lVar21 = -(ulonglong)(uVar23 * 4);
  *(ulonglong *)((longlong)auStack_444 + lVar6 + 0x4424) = uVar8;
  uVar8 = uVar8 - 2;
  while (uVar7 = param_2[uVar8 + 1], uVar7 == 0) {
    lVar21 = lVar21 + 4;
    uVar8 = uVar8 - 1;
    if (uVar8 == 0xfffffffffffffffe) goto LAB_140016a96;
  }
  lVar22 = *(longlong *)((longlong)auStack_444 + lVar6 + 0x4424);
  uVar18 = *(uint *)(param_3 + -4 + lVar22 * 4);
  uVar9 = *(ulonglong *)((longlong)auStack_444 + lVar6 + 0x4414);
  if (uVar18 == 0) {
    lVar22 = *(longlong *)((longlong)auStack_444 + lVar6 + 0x4424);
    do {
      lVar17 = lVar22;
      uVar18 = *(uint *)(param_3 + -8 + lVar17 * 4);
      lVar22 = lVar17 + -1;
    } while (uVar18 == 0);
    uVar9 = lVar17 - 2;
  }
  if (uVar8 + 1 < uVar9) goto LAB_140016a96;
  *(undefined8 **)((longlong)auStack_444 + lVar6 + 0x440c) = param_1;
  *(longlong *)((longlong)auStack_444 + lVar6 + 0x4434) = param_3;
  uVar23 = 0x1f;
  if (uVar18 != 0) {
    for (; uVar18 >> uVar23 == 0; uVar23 = uVar23 - 1) {
    }
  }
  uVar23 = uVar23 ^ 0x1f;
  bVar12 = (byte)uVar23;
  bVar19 = (char)((' ' - bVar12) * '\x04') >> 2;
  bVar11 = bVar19;
  if (uVar9 != 0) {
    *(byte *)((longlong)auStack_444 + lVar6 + 0x4443) = bVar19;
    if ((char)bVar19 < '\0') {
      *(int *)((longlong)auStack_444 + lVar6 + 0x443c) = (int)(char)bVar19;
      uVar15 = uVar9 & 3;
      lVar17 = *(longlong *)((longlong)auStack_444 + lVar6 + 0x4434);
      uVar24 = uVar9;
      if (uVar15 != 0) {
        do {
          *(int *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x240c) =
               *(int *)(lVar17 + uVar24 * 4) << (bVar12 & 0x1f);
          uVar24 = uVar24 - 1;
          uVar15 = uVar15 - 1;
        } while (uVar15 != 0);
      }
      if (3 < uVar9) {
        lVar17 = *(longlong *)((longlong)auStack_444 + lVar6 + 0x4434);
        bVar11 = (byte)*(undefined4 *)((longlong)auStack_444 + lVar6 + 0x443c);
        do {
          *(int *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x240c) =
               *(int *)(lVar17 + uVar24 * 4) << (bVar12 & 0x1f);
          *(int *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x2408) =
               *(int *)(lVar17 + -4 + uVar24 * 4) << (bVar12 & 0x1f);
          *(int *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x2404) =
               *(int *)(lVar17 + -8 + uVar24 * 4) << (bVar12 & 0x1f);
          *(int *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x2400) =
               *(int *)(lVar17 + -0xc + uVar24 * 4) << (bVar12 & 0x1f);
          uVar24 = uVar24 - 4;
        } while (uVar24 != 0);
        goto LAB_140016d08;
      }
      bVar19 = *(byte *)((longlong)auStack_444 + lVar6 + 0x4443);
      bVar11 = (byte)*(undefined4 *)((longlong)auStack_444 + lVar6 + 0x443c);
    }
    else {
      lVar17 = *(longlong *)((longlong)auStack_444 + lVar6 + 0x4434);
      uVar18 = *(uint *)(lVar17 + uVar9 * 4);
      uVar24 = uVar9;
      if ((uVar9 & 1) != 0) {
        uVar16 = uVar18 << (bVar12 & 0x1f);
        uVar18 = *(uint *)(lVar17 + -4 + uVar9 * 4);
        *(uint *)((longlong)auStack_444 + uVar9 * 4 + lVar6 + 0x240c) =
             uVar18 >> (*(byte *)((longlong)auStack_444 + lVar6 + 0x4443) & 0x1f) | uVar16;
        uVar24 = uVar9 - 1;
      }
      if (uVar9 == 1) {
LAB_140016d08:
        bVar19 = *(byte *)((longlong)auStack_444 + lVar6 + 0x4443);
      }
      else {
        *(int *)((longlong)auStack_444 + lVar6 + 0x443c) = (int)(char)bVar19;
        *(uint *)((longlong)auStack_444 + lVar6 + 0x4430) = uVar23;
        uVar4 = *(undefined4 *)((longlong)auStack_444 + lVar6 + 0x4430);
        lVar17 = *(longlong *)((longlong)auStack_444 + lVar6 + 0x4434);
        bVar19 = *(byte *)((longlong)auStack_444 + lVar6 + 0x4443);
        do {
          bVar11 = (byte)uVar4;
          uVar23 = *(uint *)(lVar17 + -4 + uVar24 * 4);
          *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x240c) =
               uVar23 >> (bVar19 & 0x1f) | uVar18 << (bVar11 & 0x1f);
          uVar18 = *(uint *)(lVar17 + -8 + uVar24 * 4);
          *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x2408) =
               uVar18 >> (bVar19 & 0x1f) | uVar23 << (bVar11 & 0x1f);
          uVar24 = uVar24 - 2;
        } while (uVar24 != 0);
        bVar19 = *(byte *)((longlong)auStack_444 + lVar6 + 0x4443);
        uVar23 = *(uint *)((longlong)auStack_444 + lVar6 + 0x4430);
        bVar11 = (byte)*(undefined4 *)((longlong)auStack_444 + lVar6 + 0x443c);
      }
    }
  }
  bVar12 = (byte)uVar23;
  *(int *)((longlong)auStack_444 + lVar6 + 0x240c) =
       **(int **)((longlong)auStack_444 + lVar6 + 0x4434) << (bVar12 & 0x1f);
  uVar18 = 0;
  if (-1 < (char)bVar19) {
    uVar18 = uVar7 >> (bVar11 & 0x1f);
  }
  *(uint *)((longlong)auStack_444 + uVar8 * 4 + lVar6 + 0x410) = uVar18;
  if (uVar8 != 0xffffffffffffffff) {
    uVar24 = uVar8 + 1;
    uVar15 = uVar8;
    if ((uVar8 + 1 & 1) != 0) {
      uVar23 = uVar7 << (bVar12 & 0x1f);
      uVar7 = param_2[uVar8];
      uVar18 = 0;
      if (-1 < (char)bVar19) {
        uVar18 = uVar7 >> (bVar11 & 0x1f);
      }
      *(uint *)((longlong)auStack_444 + uVar8 * 4 + lVar6 + 0x40c) = uVar18 | uVar23;
      uVar24 = uVar8;
    }
    while (uVar15 != 0) {
      uVar18 = param_2[uVar24 - 1];
      uVar23 = uVar18 >> (bVar11 & 0x1f);
      if ((char)bVar19 < '\0') {
        uVar23 = 0;
      }
      *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x408) =
           uVar23 | uVar7 << (bVar12 & 0x1f);
      uVar7 = param_2[uVar24 - 2];
      uVar23 = uVar7 >> (bVar11 & 0x1f);
      if ((char)bVar19 < '\0') {
        uVar23 = 0;
      }
      *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar6 + 0x404) =
           uVar18 << (bVar12 & 0x1f) | uVar23;
      uVar24 = uVar24 - 2;
      uVar15 = uVar24;
    }
  }
  *(int *)((longlong)auStack_444 + lVar6 + 0x408) = *param_2 << (bVar12 & 0x1f);
  lVar27 = (uVar8 - lVar22) + 2;
  lVar17 = uVar9 * 4 + lVar6;
  uVar8 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar9 * 4 + lVar6 + 0x240c);
  uVar24 = uVar9 + 1 & 0xfffffffffffffffe;
  lVar21 = (longlong)auStack_444 + ((lVar22 * -4 + lVar6) - lVar21) + 0x408;
  param_1 = *(undefined8 **)((longlong)auStack_444 + lVar6 + 0x440c);
  do {
    uVar15 = *(ulonglong *)((longlong)auStack_444 + lVar27 * 4 + lVar17 + 0x408);
    if (uVar15 >> 0x20 == 0) {
      uVar10 = (uVar15 & 0xffffffff) / uVar8;
      uVar15 = (uVar15 & 0xffffffff) % uVar8;
      if (uVar9 != 0) goto LAB_140016ec0;
LAB_140016e90:
      do {
        if (uVar10 >> 0x20 == 0) break;
        uVar10 = uVar10 - 1;
        uVar15 = uVar15 + uVar8;
      } while (uVar15 >> 0x20 == 0);
    }
    else {
      uVar10 = uVar15 / uVar8;
      uVar15 = uVar15 % uVar8;
      if (uVar9 == 0) goto LAB_140016e90;
LAB_140016ec0:
      do {
        if ((uVar10 >> 0x20 == 0) &&
           (*(uint *)((longlong)auStack_444 + uVar9 * 4 + lVar6 + 0x2408) * uVar10 <=
            ((ulonglong)*(uint *)((longlong)auStack_444 + lVar27 * 4 + lVar17 + 0x404) |
            uVar15 << 0x20))) break;
        uVar10 = uVar10 - 1;
        uVar15 = uVar15 + uVar8;
      } while (uVar15 >> 0x20 == 0);
    }
    lVar22 = (longlong)auStack_444 + lVar27 * 4 + lVar6 + 0x408;
    lVar26 = 0;
    uVar15 = 0;
    if (uVar9 == 0) {
LAB_140016f7a:
      uVar20 = *(uint *)((longlong)auStack_444 + uVar15 * 4 + lVar6 + 0x240c) * uVar10;
      lVar26 = (ulonglong)*(uint *)(lVar22 + uVar15 * 4) - ((uVar20 & 0xffffffff) + lVar26);
      *(int *)(lVar22 + uVar15 * 4) = (int)lVar26;
      lVar26 = (uVar20 >> 0x20) - (lVar26 >> 0x20);
    }
    else {
      do {
        uVar20 = *(uint *)((longlong)auStack_444 + uVar15 * 4 + lVar6 + 0x240c) * uVar10;
        lVar22 = (ulonglong)*(uint *)(lVar21 + uVar15 * 4) - ((uVar20 & 0xffffffff) + lVar26);
        *(int *)(lVar21 + uVar15 * 4) = (int)lVar22;
        uVar25 = *(uint *)((longlong)auStack_444 + uVar15 * 4 + lVar6 + 0x2410) * uVar10;
        lVar22 = (ulonglong)*(uint *)(lVar21 + 4 + uVar15 * 4) -
                 ((uVar25 & 0xffffffff) + ((uVar20 >> 0x20) - (lVar22 >> 0x20)));
        *(int *)(lVar21 + 4 + uVar15 * 4) = (int)lVar22;
        lVar26 = (uVar25 >> 0x20) - (lVar22 >> 0x20);
        uVar15 = uVar15 + 2;
      } while (uVar24 != uVar15);
      lVar22 = (longlong)auStack_444 + lVar27 * 4 + lVar6 + 0x408;
      if ((uVar9 + 1 & 1) != 0) goto LAB_140016f7a;
    }
    lVar26 = (ulonglong)*(uint *)((longlong)auStack_444 + lVar27 * 4 + lVar17 + 0x40c) - lVar26;
    *(int *)((longlong)auStack_444 + lVar27 * 4 + lVar17 + 0x40c) = (int)lVar26;
    *(int *)((longlong)param_1 + lVar27 * 4) = (int)uVar10;
    if (lVar26 < 0) {
      *(int *)((longlong)param_1 + lVar27 * 4) = (int)uVar10 + -1;
      uVar10 = 0;
      uVar15 = 0;
      if (uVar9 == 0) {
LAB_140016e30:
        uVar10 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar15 * 4 + lVar6 + 0x240c) +
                 (ulonglong)*(uint *)(lVar22 + uVar15 * 4) + uVar10;
        *(int *)(lVar22 + uVar15 * 4) = (int)uVar10;
        uVar10 = uVar10 >> 0x20;
      }
      else {
        do {
          uVar10 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar15 * 4 + lVar6 + 0x240c) +
                   *(uint *)(lVar21 + uVar15 * 4) + uVar10;
          *(int *)(lVar21 + uVar15 * 4) = (int)uVar10;
          uVar10 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar15 * 4 + lVar6 + 0x2410) +
                   (ulonglong)*(uint *)(lVar21 + 4 + uVar15 * 4) + (uVar10 >> 0x20);
          *(int *)(lVar21 + 4 + uVar15 * 4) = (int)uVar10;
          uVar10 = uVar10 >> 0x20;
          uVar15 = uVar15 + 2;
        } while (uVar24 != uVar15);
        if ((uVar9 + 1 & 1) != 0) goto LAB_140016e30;
      }
      piVar1 = (int *)((longlong)auStack_444 + lVar27 * 4 + lVar17 + 0x40c);
      *piVar1 = *piVar1 + (int)uVar10;
    }
    lVar21 = lVar21 + -4;
    bVar28 = lVar27 != 0;
    lVar27 = lVar27 + -1;
  } while (bVar28);
LAB_140016a96:
  if ((int)(*(uint *)((longlong)auStack_444 + lVar6 + 0x4420) ^
           *(uint *)((longlong)auStack_444 + lVar6 + 0x441c)) < 0) {
    if (*(longlong *)((longlong)auStack_444 + lVar6 + 0x4414) == 0) {
      bVar28 = true;
      uVar8 = 0;
    }
    else {
      uVar9 = *(ulonglong *)((longlong)auStack_444 + lVar6 + 0x4424);
      bVar28 = true;
      uVar8 = 0;
      do {
        uVar7 = *(uint *)((longlong)param_1 + uVar8 * 4 + 4);
        uVar18 = ~*(uint *)((longlong)param_1 + uVar8 * 4);
        *(uint *)((longlong)param_1 + uVar8 * 4) = bVar28 + uVar18;
        uVar7 = ~uVar7;
        uVar18 = (uint)CARRY4((uint)bVar28,uVar18);
        bVar28 = CARRY4(uVar7,uVar18);
        *(uint *)((longlong)param_1 + uVar8 * 4 + 4) = uVar7 + uVar18;
        uVar8 = uVar8 + 2;
      } while (((uint)uVar9 & 0x1ffe) != uVar8);
      if ((uVar9 & 1) == 0) {
        return;
      }
    }
    *(uint *)((longlong)param_1 + uVar8 * 4) =
         (uint)bVar28 + ~*(uint *)((longlong)param_1 + uVar8 * 4);
  }
  return;
}

