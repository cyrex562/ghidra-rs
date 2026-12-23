
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */

undefined1 __cdecl
__modei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,ulong64 param_5)

{
  int iVar1;
  int iVar2;
  short sVar3;
  ulonglong uVar4;
  byte bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  byte bVar9;
  ushort uVar10;
  uchar *puVar11;
  ulonglong uVar12;
  longlong lVar13;
  int *piVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  longlong lVar18;
  uint uVar19;
  ulonglong uVar20;
  longlong lVar21;
  ulonglong uVar22;
  uint uVar23;
  ulonglong uVar24;
  bool bVar25;
  undefined8 uStack_4080;
  uint auStack_4078 [2047];
  uint local_207c;
  uint auStack_2078 [2062];
  
  if (param_5 == 0) {
    uVar16 = 1;
  }
  else {
    uVar10 = (short)(((int)param_5 + 7U & 0x1fff8) >> 3) - 1;
    sVar3 = 0xf;
    if (uVar10 != 0) {
      for (; uVar10 >> sVar3 == 0; sVar3 = sVar3 + -1) {
      }
    }
    uVar19 = 1 << (0x10 - ((byte)sVar3 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar16 = 0x10;
    if (uVar19 < 0x10) {
      uVar16 = uVar19;
    }
  }
  uVar16 = -uVar16 & ((ushort)(((short)((param_5 & 0xffff) >> 3) + 1) - (ushort)((param_5 & 7) == 0)
                              ) + uVar16) - 1;
  uVar8 = (ulonglong)uVar16 & 0xffff;
  uVar4 = uVar8 >> 2;
  iVar1 = *(int *)(param_2 + uVar4 * 4 + -4);
  iVar2 = *(int *)(param_3 + uVar4 * 4 + -4);
  uVar19 = (uint)uVar4;
  if ((iVar1 < 0) && ((short)uVar16 != 0)) {
    if ((int)uVar8 == 4) {
      bVar25 = true;
      uVar20 = 0;
    }
    else {
      bVar25 = true;
      uVar20 = 0;
      do {
        uVar17 = *(uint *)(param_2 + uVar20 * 4);
        *(uint *)(param_4 + uVar20 * 4) = (uint)bVar25 + ~uVar17;
        uVar17 = (uint)CARRY4((uint)bVar25,~uVar17);
        bVar25 = CARRY4(~*(uint *)(param_2 + uVar20 * 4 + 4),uVar17);
        *(uint *)(param_4 + uVar20 * 4 + 4) = ~*(uint *)(param_2 + uVar20 * 4 + 4) + uVar17;
        uVar20 = uVar20 + 2;
      } while ((uVar19 & 0x1ffe) != uVar20);
      if ((uVar4 & 1) == 0) goto LAB_1400135f8;
    }
    *(uint *)(param_4 + uVar20 * 4) = (uint)bVar25 + ~*(uint *)(param_2 + uVar20 * 4);
  }
LAB_1400135f8:
  if (iVar2 < 0) {
    piVar14 = (int *)(param_4 + uVar8);
    if ((uVar16 & 0xffff) == 0) {
      if (iVar1 < 0) {
        param_2 = param_4;
      }
      param_3 = (uchar *)piVar14;
      goto LAB_140013700;
    }
    if ((int)uVar8 == 4) {
      bVar25 = true;
      uVar20 = 0;
LAB_14001368a:
      piVar14[uVar20] = (uint)bVar25 + ~*(uint *)(param_3 + uVar20 * 4);
    }
    else {
      bVar25 = true;
      uVar20 = 0;
      do {
        uVar17 = *(uint *)(param_3 + uVar20 * 4);
        *(uint *)(param_4 + uVar20 * 4 + uVar8) = (uint)bVar25 + ~uVar17;
        uVar17 = (uint)CARRY4((uint)bVar25,~uVar17);
        bVar25 = CARRY4(~*(uint *)(param_3 + uVar20 * 4 + 4),uVar17);
        *(uint *)(param_4 + uVar20 * 4 + uVar8 + 4) = ~*(uint *)(param_3 + uVar20 * 4 + 4) + uVar17;
        uVar20 = uVar20 + 2;
      } while ((uVar19 & 0x1ffe) != uVar20);
      if ((uVar4 & 1) != 0) goto LAB_14001368a;
    }
    if (iVar1 < 0) {
      param_2 = param_4;
    }
  }
  else {
    if (iVar1 < 0) {
      param_2 = param_4;
    }
    piVar14 = (int *)param_3;
    if ((uVar16 & 0xffff) == 0) goto LAB_140013700;
  }
  uVar17 = (uint)(uVar8 - 4);
  puVar11 = param_1;
  if ((~uVar17 & 0x1c) != 0) {
    uVar20 = (ulonglong)(((uint)(uVar8 - 4 >> 2) & 0x3fffffff) + 1 & 7);
    do {
      puVar11[0] = '\0';
      puVar11[1] = '\0';
      puVar11[2] = '\0';
      puVar11[3] = '\0';
      puVar11 = puVar11 + 4;
      uVar20 = uVar20 - 1;
    } while (uVar20 != 0);
  }
  param_3 = (uchar *)piVar14;
  if (0x1b < uVar17) {
    do {
      puVar11[0] = '\0';
      puVar11[1] = '\0';
      puVar11[2] = '\0';
      puVar11[3] = '\0';
      puVar11[4] = '\0';
      puVar11[5] = '\0';
      puVar11[6] = '\0';
      puVar11[7] = '\0';
      puVar11[8] = '\0';
      puVar11[9] = '\0';
      puVar11[10] = '\0';
      puVar11[0xb] = '\0';
      puVar11[0xc] = '\0';
      puVar11[0xd] = '\0';
      puVar11[0xe] = '\0';
      puVar11[0xf] = '\0';
      puVar11[0x10] = '\0';
      puVar11[0x11] = '\0';
      puVar11[0x12] = '\0';
      puVar11[0x13] = '\0';
      puVar11[0x14] = '\0';
      puVar11[0x15] = '\0';
      puVar11[0x16] = '\0';
      puVar11[0x17] = '\0';
      puVar11[0x18] = '\0';
      puVar11[0x19] = '\0';
      puVar11[0x1a] = '\0';
      puVar11[0x1b] = '\0';
      puVar11[0x1c] = '\0';
      puVar11[0x1d] = '\0';
      puVar11[0x1e] = '\0';
      puVar11[0x1f] = '\0';
      puVar11 = puVar11 + 0x20;
    } while (puVar11 != param_1 + uVar8);
  }
LAB_140013700:
  lVar13 = -(ulonglong)(uVar19 * 4);
  uVar20 = uVar4 - 2;
  while (uVar17 = *(uint *)((longlong)param_2 + (uVar20 + 1) * 4), uVar17 == 0) {
    lVar13 = lVar13 + 4;
    uVar20 = uVar20 - 1;
    if (uVar20 == 0xfffffffffffffffe) goto joined_r0x0001400137a5;
  }
  uVar23 = *(uint *)((longlong)param_3 + (uVar4 - 1) * 4);
  uVar22 = uVar20 + 1;
  uVar6 = uVar4;
  uVar12 = uVar4 - 1;
  if (uVar23 == 0) {
    do {
      uVar12 = uVar6;
      uVar23 = *(uint *)((longlong)param_3 + (uVar12 - 2) * 4);
      uVar6 = uVar12 - 1;
    } while (uVar23 == 0);
    uVar12 = uVar12 - 2;
  }
  if (uVar22 < uVar12) {
    if ((uVar16 & 0xffff) != 0) {
      uVar20 = 0;
      do {
        param_1[uVar20] = *(uchar *)((longlong)param_2 + uVar20);
        uVar20 = uVar20 + 1;
      } while (uVar20 < uVar8);
    }
  }
  else {
    iVar2 = 0x1f;
    if (uVar23 != 0) {
      for (; uVar23 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar5 = (byte)iVar2 ^ 0x1f;
    bVar9 = (char)((' ' - bVar5) * '\x04') >> 2;
    if (uVar12 != 0) {
      uVar16 = *(uint *)((longlong)param_3 + uVar12 * 4);
      uVar8 = uVar12;
      if ((uVar12 & 1) != 0) {
        uVar15 = uVar16 << (bVar5 & 0x1f);
        uVar16 = *(uint *)((longlong)param_3 + (uVar12 - 1) * 4);
        uVar23 = 0;
        if (-1 < (char)bVar9) {
          uVar23 = uVar16 >> (bVar9 & 0x1f);
        }
        *(uint *)((longlong)&uStack_4080 + (uVar12 + 1) * 4) = uVar23 | uVar15;
        uVar8 = uVar12 - 1;
      }
      if (uVar12 != 1) {
        do {
          uVar23 = *(uint *)((longlong)param_3 + (uVar8 - 1) * 4);
          uVar15 = uVar23 >> (bVar9 & 0x1f);
          if ((char)bVar9 < '\0') {
            uVar15 = 0;
          }
          *(uint *)((longlong)&uStack_4080 + (uVar8 + 1) * 4) = uVar15 | uVar16 << (bVar5 & 0x1f);
          uVar16 = *(uint *)((longlong)param_3 + (uVar8 - 2) * 4);
          uVar15 = uVar16 >> (bVar9 & 0x1f);
          if ((char)bVar9 < '\0') {
            uVar15 = 0;
          }
          *(uint *)((longlong)&uStack_4080 + uVar8 * 4) = uVar23 << (bVar5 & 0x1f) | uVar15;
          uVar8 = uVar8 - 2;
        } while (uVar8 != 0);
      }
    }
    uStack_4080._4_4_ = *(int *)param_3 << (bVar5 & 0x1f);
    uVar16 = 0;
    if (-1 < (char)bVar9) {
      uVar16 = uVar17 >> (bVar9 & 0x1f);
    }
    auStack_2078[uVar20 + 1] = uVar16;
    if (uVar20 != 0xffffffffffffffff) {
      if ((uVar22 & 1) != 0) {
        uVar23 = uVar17 << (bVar5 & 0x1f);
        uVar17 = *(uint *)((longlong)param_2 + uVar20 * 4);
        uVar16 = 0;
        if (-1 < (char)bVar9) {
          uVar16 = uVar17 >> (bVar9 & 0x1f);
        }
        auStack_2078[uVar20] = uVar16 | uVar23;
        uVar22 = uVar20;
      }
      if (uVar20 != 0) {
        do {
          uVar16 = *(uint *)((longlong)param_2 + (uVar22 - 1) * 4);
          uVar23 = uVar16 >> (bVar9 & 0x1f);
          if ((char)bVar9 < '\0') {
            uVar23 = 0;
          }
          *(uint *)((longlong)&uStack_4080 + (uVar22 + 0x801) * 4) =
               uVar23 | uVar17 << (bVar5 & 0x1f);
          uVar17 = *(uint *)((longlong)param_2 + (uVar22 - 2) * 4);
          uVar23 = uVar17 >> (bVar9 & 0x1f);
          if ((char)bVar9 < '\0') {
            uVar23 = 0;
          }
          *(uint *)((longlong)&uStack_4080 + (uVar22 + 0x800) * 4) =
               uVar16 << (bVar5 & 0x1f) | uVar23;
          uVar22 = uVar22 - 2;
        } while (uVar22 != 0);
      }
    }
    local_207c = *(int *)param_2 << (bVar5 & 0x1f);
    lVar21 = (uVar20 - uVar6) + 2;
    uVar20 = (ulonglong)*(uint *)((longlong)&uStack_4080 + (uVar12 + 1) * 4);
    uVar8 = uVar12 + 1 & 0xfffffffffffffffe;
    lVar13 = (longlong)auStack_4078 + (uVar6 * -4 - lVar13) + 0x1ffc;
    do {
      uVar22 = *(ulonglong *)((longlong)&uStack_4080 + (uVar12 + lVar21 + 0x801) * 4);
      if (uVar22 >> 0x20 == 0) {
        uVar6 = (uVar22 & 0xffffffff) / uVar20;
        uVar22 = (uVar22 & 0xffffffff) % uVar20;
        if (uVar12 != 0) goto LAB_140013ac0;
LAB_140013a90:
        do {
          if (uVar6 >> 0x20 == 0) break;
          uVar6 = uVar6 - 1;
          uVar22 = uVar22 + uVar20;
        } while (uVar22 >> 0x20 == 0);
      }
      else {
        uVar6 = uVar22 / uVar20;
        uVar22 = uVar22 % uVar20;
        if (uVar12 == 0) goto LAB_140013a90;
LAB_140013ac0:
        do {
          if ((uVar6 >> 0x20 == 0) &&
             (*(uint *)((longlong)&uStack_4080 + uVar12 * 4) * uVar6 <=
              ((ulonglong)*(uint *)((longlong)&uStack_4080 + (uVar12 + lVar21 + 0x800) * 4) |
              uVar22 << 0x20))) break;
          uVar6 = uVar6 - 1;
          uVar22 = uVar22 + uVar20;
        } while (uVar22 >> 0x20 == 0);
      }
      lVar18 = 0;
      uVar22 = 0;
      if (uVar12 == 0) {
LAB_140013b80:
        uVar6 = uVar6 * *(uint *)((longlong)&uStack_4080 + (uVar22 + 1) * 4);
        lVar18 = (ulonglong)*(uint *)((longlong)&uStack_4080 + (lVar21 + uVar22 + 0x801) * 4) -
                 ((uVar6 & 0xffffffff) + lVar18);
        *(int *)((longlong)&uStack_4080 + (lVar21 + uVar22 + 0x801) * 4) = (int)lVar18;
        lVar18 = (ulonglong)auStack_2078[uVar12 + lVar21] - ((uVar6 >> 0x20) - (lVar18 >> 0x20));
        auStack_2078[uVar12 + lVar21] = (uint)lVar18;
      }
      else {
        do {
          uVar24 = *(uint *)((longlong)&uStack_4080 + (uVar22 + 1) * 4) * uVar6;
          lVar18 = (ulonglong)*(uint *)(lVar13 + uVar22 * 4) - ((uVar24 & 0xffffffff) + lVar18);
          *(int *)(lVar13 + uVar22 * 4) = (int)lVar18;
          uVar7 = *(uint *)((longlong)&uStack_4080 + (uVar22 + 2) * 4) * uVar6;
          lVar18 = (ulonglong)*(uint *)(lVar13 + 4 + uVar22 * 4) -
                   ((uVar7 & 0xffffffff) + ((uVar24 >> 0x20) - (lVar18 >> 0x20)));
          *(int *)(lVar13 + 4 + uVar22 * 4) = (int)lVar18;
          lVar18 = (uVar7 >> 0x20) - (lVar18 >> 0x20);
          uVar22 = uVar22 + 2;
        } while (uVar8 != uVar22);
        if ((uVar12 + 1 & 1) != 0) goto LAB_140013b80;
        lVar18 = (ulonglong)auStack_2078[uVar12 + lVar21] - lVar18;
        auStack_2078[uVar12 + lVar21] = (uint)lVar18;
      }
      if (lVar18 < 0) {
        uVar6 = 0;
        uVar22 = 0;
        if (uVar12 == 0) {
LAB_140013a30:
          uVar6 = (ulonglong)*(uint *)((longlong)&uStack_4080 + (uVar22 + 1) * 4) +
                  (ulonglong)*(uint *)((longlong)&uStack_4080 + (lVar21 + uVar22 + 0x801) * 4) +
                  uVar6;
          *(int *)((longlong)&uStack_4080 + (lVar21 + uVar22 + 0x801) * 4) = (int)uVar6;
          uVar6 = uVar6 >> 0x20;
        }
        else {
          do {
            uVar6 = (ulonglong)*(uint *)((longlong)&uStack_4080 + (uVar22 + 1) * 4) +
                    *(uint *)(lVar13 + uVar22 * 4) + uVar6;
            *(int *)(lVar13 + uVar22 * 4) = (int)uVar6;
            uVar6 = (ulonglong)*(uint *)((longlong)&uStack_4080 + (uVar22 + 2) * 4) +
                    (ulonglong)*(uint *)(lVar13 + 4 + uVar22 * 4) + (uVar6 >> 0x20);
            *(int *)(lVar13 + 4 + uVar22 * 4) = (int)uVar6;
            uVar6 = uVar6 >> 0x20;
            uVar22 = uVar22 + 2;
          } while (uVar8 != uVar22);
          if ((uVar12 + 1 & 1) != 0) goto LAB_140013a30;
        }
        auStack_2078[uVar12 + lVar21] = auStack_2078[uVar12 + lVar21] + (int)uVar6;
      }
      lVar13 = lVar13 + -4;
      bVar25 = lVar21 != 0;
      lVar21 = lVar21 + -1;
    } while (bVar25);
    uVar20 = 0;
    if (uVar12 == 0) {
LAB_140013cc2:
      uVar16 = 0;
      if (-1 < (char)bVar9) {
        uVar16 = auStack_2078[uVar20] << (bVar9 & 0x1f);
      }
      *(uint *)(param_1 + uVar20 * 4) = uVar16 | local_207c >> (bVar5 & 0x1f);
    }
    else {
      do {
        uVar16 = auStack_2078[uVar20];
        uVar17 = uVar16 << (bVar9 & 0x1f);
        if ((char)bVar9 < '\0') {
          uVar17 = 0;
        }
        *(uint *)(param_1 + uVar20 * 4) = uVar17 | local_207c >> (bVar5 & 0x1f);
        local_207c = auStack_2078[uVar20 + 1];
        uVar17 = local_207c << (bVar9 & 0x1f);
        if ((char)bVar9 < '\0') {
          uVar17 = 0;
        }
        *(uint *)(param_1 + uVar20 * 4 + 4) = uVar16 >> (bVar5 & 0x1f) | uVar17;
        uVar20 = uVar20 + 2;
      } while (uVar8 != uVar20);
      if ((uVar12 + 1 & 1) != 0) goto LAB_140013cc2;
    }
    uVar16 = *(uint *)((longlong)&uStack_4080 + (uVar12 + 0x801) * 4) >> (bVar5 & 0x1f);
    uVar8 = (ulonglong)uVar16;
    *(uint *)(param_1 + uVar12 * 4) = uVar16;
  }
joined_r0x0001400137a5:
  if (iVar1 < 0) {
    if (uVar4 - 1 == 0) {
      bVar25 = true;
      uVar8 = 0;
    }
    else {
      bVar25 = true;
      uVar8 = 0;
      do {
        uVar16 = *(uint *)(param_1 + uVar8 * 4);
        uVar17 = *(uint *)(param_1 + uVar8 * 4 + 4);
        *(uint *)(param_1 + uVar8 * 4) = (uint)bVar25 + ~uVar16;
        uVar16 = (uint)CARRY4((uint)bVar25,~uVar16);
        bVar25 = CARRY4(~uVar17,uVar16);
        *(uint *)(param_1 + uVar8 * 4 + 4) = ~uVar17 + uVar16;
        uVar8 = uVar8 + 2;
      } while ((uVar19 & 0x1ffe) != uVar8);
      if ((uVar4 & 1) == 0) goto LAB_140013d69;
    }
    *(uint *)(param_1 + uVar8 * 4) = (uint)bVar25 + ~*(uint *)(param_1 + uVar8 * 4);
  }
LAB_140013d69:
  return (char)uVar8;
}

