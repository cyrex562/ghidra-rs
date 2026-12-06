
void FUN_140006e90(undefined8 *param_1,int *param_2,int *param_3,ulonglong param_4)

{
  int *piVar1;
  int iVar2;
  int iVar3;
  short sVar4;
  longlong lVar5;
  longlong lVar6;
  byte bVar7;
  ushort uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  uint uVar12;
  undefined8 *puVar13;
  byte bVar14;
  ulonglong uVar15;
  longlong lVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  byte bVar19;
  longlong lVar20;
  uint uVar21;
  ulonglong uVar22;
  longlong lVar23;
  ulonglong uVar24;
  longlong lVar25;
  bool bVar26;
  ulonglong auStack_444 [128];
  
  uVar10 = FUN_140004530();
  lVar5 = -uVar10;
  if (param_4 == 0) {
    uVar12 = 1;
  }
  else {
    uVar8 = (short)(((int)param_4 + 7U & 0x1fff8) >> 3) - 1;
    sVar4 = 0xf;
    if (uVar8 != 0) {
      for (; uVar8 >> sVar4 == 0; sVar4 = sVar4 + -1) {
      }
    }
    uVar9 = 1 << (0x10 - ((byte)sVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar12 = 0x10;
    if (uVar9 < 0x10) {
      uVar12 = uVar9;
    }
  }
  uVar12 = -uVar12 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0)
                              ) + uVar12) - 1;
  uVar24 = (ulonglong)uVar12 & 0xffff;
  uVar10 = uVar24 >> 2;
  iVar2 = param_2[uVar10 - 1];
  iVar3 = param_3[uVar10 - 1];
  if ((iVar2 < 0) && ((short)uVar12 != 0)) {
    if ((int)uVar24 == 4) {
      bVar26 = true;
      uVar17 = 0;
    }
    else {
      bVar26 = true;
      uVar17 = 0;
      do {
        uVar9 = param_2[uVar17];
        param_2[uVar17] = (uint)bVar26 + ~uVar9;
        uVar9 = (uint)CARRY4((uint)bVar26,~uVar9);
        bVar26 = CARRY4(~param_2[uVar17 + 1],uVar9);
        param_2[uVar17 + 1] = ~param_2[uVar17 + 1] + uVar9;
        uVar17 = uVar17 + 2;
      } while (((uint)uVar10 & 0x1ffe) != uVar17);
      if ((uVar10 & 1) == 0) goto LAB_140006f98;
    }
    param_2[uVar17] = (uint)bVar26 + ~param_2[uVar17];
  }
LAB_140006f98:
  *(int *)((longlong)auStack_444 + lVar5 + 0x4414) = iVar2;
  if (iVar3 < 0 && (uVar12 & 0xffff) != 0) {
    if ((int)uVar24 == 4) {
      bVar26 = true;
      uVar17 = 0;
    }
    else {
      bVar26 = true;
      uVar17 = 0;
      do {
        uVar12 = param_3[uVar17];
        param_3[uVar17] = (uint)bVar26 + ~uVar12;
        uVar12 = (uint)CARRY4((uint)bVar26,~uVar12);
        bVar26 = CARRY4(~param_3[uVar17 + 1],uVar12);
        param_3[uVar17 + 1] = ~param_3[uVar17 + 1] + uVar12;
        uVar17 = uVar17 + 2;
      } while (((uint)uVar10 & 0x1ffe) != uVar17);
      if ((uVar10 & 1) == 0) goto LAB_14000702a;
    }
    param_3[uVar17] = (uint)bVar26 + ~param_3[uVar17];
  }
  else if ((uVar12 & 0xffff) == 0) goto LAB_140007080;
LAB_14000702a:
  uVar12 = (uint)(uVar24 - 4);
  puVar13 = param_1;
  if ((~uVar12 & 0x1c) != 0) {
    uVar17 = (ulonglong)(((uint)(uVar24 - 4 >> 2) & 0x3fffffff) + 1 & 7);
    do {
      *(undefined4 *)puVar13 = 0;
      puVar13 = (undefined8 *)((longlong)puVar13 + 4);
      uVar17 = uVar17 - 1;
    } while (uVar17 != 0);
  }
  if (0x1b < uVar12) {
    do {
      *puVar13 = 0;
      puVar13[1] = 0;
      puVar13[2] = 0;
      puVar13[3] = 0;
      puVar13 = puVar13 + 4;
    } while (puVar13 != (undefined8 *)(uVar24 + (longlong)param_1));
  }
LAB_140007080:
  *(int *)((longlong)auStack_444 + lVar5 + 0x4418) = iVar3;
  uVar24 = uVar10 - 1;
  *(ulonglong *)((longlong)auStack_444 + lVar5 + 0x440c) = uVar10;
  uVar12 = param_2[uVar10 - 1];
  *(ulonglong *)((longlong)auStack_444 + lVar5 + 0x441c) = uVar24;
  if (uVar12 == 0) {
    uVar24 = *(ulonglong *)((longlong)auStack_444 + lVar5 + 0x441c);
    do {
      if (uVar24 == 0) goto LAB_140007105;
      uVar12 = param_2[uVar24 - 1];
      uVar24 = uVar24 - 1;
    } while (uVar12 == 0);
  }
  uVar9 = param_3[*(longlong *)((longlong)auStack_444 + lVar5 + 0x440c) + -1];
  uVar10 = *(ulonglong *)((longlong)auStack_444 + lVar5 + 0x441c);
  if (uVar9 == 0) {
    uVar10 = *(ulonglong *)((longlong)auStack_444 + lVar5 + 0x441c);
    do {
      uVar9 = param_3[uVar10 - 1];
      uVar10 = uVar10 - 1;
    } while (uVar9 == 0);
  }
  lVar23 = uVar24 - uVar10;
  if (uVar10 <= uVar24) {
    iVar2 = 0x1f;
    if (uVar9 != 0) {
      for (; uVar9 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar7 = (byte)iVar2 ^ 0x1f;
    bVar19 = (char)((' ' - bVar7) * '\x04') >> 2;
    bVar14 = bVar19;
    if (uVar10 != 0) {
      if ((char)bVar19 < '\0') {
        uVar22 = uVar10 & 3;
        uVar17 = uVar10;
        if (uVar22 != 0) {
          do {
            *(int *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x240c) =
                 param_3[uVar17] << (bVar7 & 0x1f);
            uVar17 = uVar17 - 1;
            uVar22 = uVar22 - 1;
          } while (uVar22 != 0);
        }
        if (3 < uVar10) {
          do {
            *(int *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x240c) =
                 param_3[uVar17] << (bVar7 & 0x1f);
            *(int *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x2408) =
                 param_3[uVar17 - 1] << (bVar7 & 0x1f);
            *(int *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x2404) =
                 param_3[uVar17 - 2] << (bVar7 & 0x1f);
            *(int *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x2400) =
                 param_3[uVar17 - 3] << (bVar7 & 0x1f);
            uVar17 = uVar17 - 4;
          } while (uVar17 != 0);
        }
      }
      else {
        *(int *)((longlong)auStack_444 + lVar5 + 0x4428) = (int)(char)bVar19;
        uVar9 = param_3[uVar10];
        uVar17 = uVar10;
        if ((uVar10 & 1) != 0) {
          uVar21 = uVar9 << (bVar7 & 0x1f);
          uVar9 = param_3[uVar10 - 1];
          *(uint *)((longlong)auStack_444 + uVar10 * 4 + lVar5 + 0x240c) =
               uVar9 >> (bVar19 & 0x1f) | uVar21;
          uVar17 = uVar10 - 1;
        }
        if (uVar10 != 1) {
          do {
            uVar21 = param_3[uVar17 - 1];
            *(uint *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x240c) =
                 uVar21 >> (bVar19 & 0x1f) | uVar9 << (bVar7 & 0x1f);
            uVar9 = param_3[uVar17 - 2];
            *(uint *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x2408) =
                 uVar9 >> (bVar19 & 0x1f) | uVar21 << (bVar7 & 0x1f);
            uVar17 = uVar17 - 2;
          } while (uVar17 != 0);
        }
        bVar14 = (byte)*(undefined4 *)((longlong)auStack_444 + lVar5 + 0x4428);
      }
    }
    *(int *)((longlong)auStack_444 + lVar5 + 0x240c) = *param_3 << (bVar7 & 0x1f);
    uVar9 = 0;
    if (-1 < (char)bVar19) {
      uVar9 = uVar12 >> (bVar14 & 0x1f);
    }
    *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar5 + 0x40c) = uVar9;
    if (uVar24 != 0) {
      uVar17 = uVar24;
      if ((uVar24 & 1) != 0) {
        uVar21 = uVar12 << (bVar7 & 0x1f);
        uVar12 = param_2[uVar24 - 1];
        uVar9 = 0;
        if (-1 < (char)bVar19) {
          uVar9 = uVar12 >> (bVar14 & 0x1f);
        }
        *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar5 + 0x408) = uVar9 | uVar21;
        uVar17 = uVar24 - 1;
      }
      if (uVar24 != 1) {
        do {
          uVar9 = param_2[uVar17 - 1];
          uVar21 = uVar9 >> (bVar14 & 0x1f);
          if ((char)bVar19 < '\0') {
            uVar21 = 0;
          }
          *(uint *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x408) =
               uVar21 | uVar12 << (bVar7 & 0x1f);
          uVar12 = param_2[uVar17 - 2];
          uVar21 = uVar12 >> (bVar14 & 0x1f);
          if ((char)bVar19 < '\0') {
            uVar21 = 0;
          }
          *(uint *)((longlong)auStack_444 + uVar17 * 4 + lVar5 + 0x404) =
               uVar9 << (bVar7 & 0x1f) | uVar21;
          uVar17 = uVar17 - 2;
        } while (uVar17 != 0);
      }
    }
    *(int *)((longlong)auStack_444 + lVar5 + 0x408) = *param_2 << (bVar7 & 0x1f);
    lVar6 = uVar10 * 4 + lVar5;
    uVar17 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar10 * 4 + lVar5 + 0x240c);
    uVar22 = uVar10 + 1 & 0xfffffffffffffffe;
    lVar25 = (longlong)auStack_444 + uVar10 * -4 + uVar24 * 4 + lVar5 + 0x40c;
    do {
      uVar24 = *(ulonglong *)((longlong)auStack_444 + lVar23 * 4 + lVar6 + 0x408);
      if (uVar24 >> 0x20 == 0) {
        uVar11 = (uVar24 & 0xffffffff) / uVar17;
        uVar24 = (uVar24 & 0xffffffff) % uVar17;
        if (uVar10 == 0) goto LAB_140007460;
LAB_140007490:
        do {
          if ((uVar11 >> 0x20 == 0) &&
             (*(uint *)((longlong)auStack_444 + uVar10 * 4 + lVar5 + 0x2408) * uVar11 <=
              ((ulonglong)*(uint *)((longlong)auStack_444 + lVar23 * 4 + lVar6 + 0x404) |
              uVar24 << 0x20))) break;
          uVar11 = uVar11 - 1;
          uVar24 = uVar24 + uVar17;
        } while (uVar24 >> 0x20 == 0);
      }
      else {
        uVar11 = uVar24 / uVar17;
        uVar24 = uVar24 % uVar17;
        if (uVar10 != 0) goto LAB_140007490;
LAB_140007460:
        do {
          if (uVar11 >> 0x20 == 0) break;
          uVar11 = uVar11 - 1;
          uVar24 = uVar24 + uVar17;
        } while (uVar24 >> 0x20 == 0);
      }
      lVar20 = (longlong)auStack_444 + lVar23 * 4 + lVar5 + 0x408;
      if (uVar10 == 0) {
        lVar16 = 0;
        uVar24 = 0;
LAB_140007565:
        uVar15 = *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar5 + 0x240c) * uVar11;
        lVar16 = (ulonglong)*(uint *)(lVar20 + uVar24 * 4) - ((uVar15 & 0xffffffff) + lVar16);
        *(int *)(lVar20 + uVar24 * 4) = (int)lVar16;
        lVar16 = (uVar15 >> 0x20) - (lVar16 >> 0x20);
      }
      else {
        lVar16 = 0;
        uVar24 = 0;
        do {
          uVar18 = *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar5 + 0x240c) * uVar11;
          lVar20 = (ulonglong)*(uint *)(lVar25 + -4 + uVar24 * 4) - ((uVar18 & 0xffffffff) + lVar16)
          ;
          *(int *)(lVar25 + -4 + uVar24 * 4) = (int)lVar20;
          uVar15 = *(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar5 + 0x2410) * uVar11;
          lVar20 = (ulonglong)*(uint *)(lVar25 + uVar24 * 4) -
                   ((uVar15 & 0xffffffff) + ((uVar18 >> 0x20) - (lVar20 >> 0x20)));
          *(int *)(lVar25 + uVar24 * 4) = (int)lVar20;
          lVar16 = (uVar15 >> 0x20) - (lVar20 >> 0x20);
          uVar24 = uVar24 + 2;
        } while (uVar22 != uVar24);
        lVar20 = (longlong)auStack_444 + lVar23 * 4 + lVar5 + 0x408;
        if ((uVar10 + 1 & 1) != 0) goto LAB_140007565;
      }
      lVar16 = (ulonglong)*(uint *)((longlong)auStack_444 + lVar23 * 4 + lVar6 + 0x40c) - lVar16;
      *(int *)((longlong)auStack_444 + lVar23 * 4 + lVar6 + 0x40c) = (int)lVar16;
      *(int *)((longlong)param_1 + lVar23 * 4) = (int)uVar11;
      if (lVar16 < 0) {
        *(int *)((longlong)param_1 + lVar23 * 4) = (int)uVar11 + -1;
        if (uVar10 == 0) {
          uVar11 = 0;
          uVar24 = 0;
LAB_1400073fa:
          uVar11 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar5 + 0x240c) +
                   (ulonglong)*(uint *)(lVar20 + uVar24 * 4) + uVar11;
          *(int *)(lVar20 + uVar24 * 4) = (int)uVar11;
          uVar11 = uVar11 >> 0x20;
        }
        else {
          uVar11 = 0;
          uVar24 = 0;
          do {
            uVar11 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar5 + 0x240c) +
                     *(uint *)(lVar25 + -4 + uVar24 * 4) + uVar11;
            *(int *)(lVar25 + -4 + uVar24 * 4) = (int)uVar11;
            uVar11 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar24 * 4 + lVar5 + 0x2410) +
                     (ulonglong)*(uint *)(lVar25 + uVar24 * 4) + (uVar11 >> 0x20);
            *(int *)(lVar25 + uVar24 * 4) = (int)uVar11;
            uVar11 = uVar11 >> 0x20;
            uVar24 = uVar24 + 2;
          } while (uVar22 != uVar24);
          if ((uVar10 + 1 & 1) != 0) goto LAB_1400073fa;
        }
        piVar1 = (int *)((longlong)auStack_444 + lVar23 * 4 + lVar6 + 0x40c);
        *piVar1 = *piVar1 + (int)uVar11;
      }
      lVar25 = lVar25 + -4;
      bVar26 = lVar23 != 0;
      lVar23 = lVar23 + -1;
    } while (bVar26);
  }
LAB_140007105:
  if ((int)(*(uint *)((longlong)auStack_444 + lVar5 + 0x4418) ^
           *(uint *)((longlong)auStack_444 + lVar5 + 0x4414)) < 0) {
    if (*(longlong *)((longlong)auStack_444 + lVar5 + 0x441c) == 0) {
      bVar26 = true;
      uVar10 = 0;
    }
    else {
      uVar24 = *(ulonglong *)((longlong)auStack_444 + lVar5 + 0x440c);
      bVar26 = true;
      uVar10 = 0;
      do {
        uVar12 = *(uint *)((longlong)param_1 + uVar10 * 4 + 4);
        uVar9 = ~*(uint *)((longlong)param_1 + uVar10 * 4);
        *(uint *)((longlong)param_1 + uVar10 * 4) = bVar26 + uVar9;
        uVar12 = ~uVar12;
        uVar9 = (uint)CARRY4((uint)bVar26,uVar9);
        bVar26 = CARRY4(uVar12,uVar9);
        *(uint *)((longlong)param_1 + uVar10 * 4 + 4) = uVar12 + uVar9;
        uVar10 = uVar10 + 2;
      } while (((uint)uVar24 & 0x1ffe) != uVar10);
      if ((uVar24 & 1) == 0) {
        return;
      }
    }
    *(uint *)((longlong)param_1 + uVar10 * 4) =
         (uint)bVar26 + ~*(uint *)((longlong)param_1 + uVar10 * 4);
  }
  return;
}

