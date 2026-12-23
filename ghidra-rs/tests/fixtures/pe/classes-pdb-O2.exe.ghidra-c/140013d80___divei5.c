
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */

undefined1 __cdecl
__divei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,ulong64 param_5)

{
  short sVar1;
  int iVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ushort uVar7;
  uint uVar8;
  uint uVar9;
  uchar *puVar10;
  ulonglong uVar11;
  byte bVar12;
  int *piVar13;
  uint uVar14;
  uint uVar15;
  byte bVar16;
  longlong lVar17;
  longlong lVar18;
  uint uVar19;
  ulonglong uVar20;
  longlong lVar21;
  ulonglong uVar22;
  longlong lVar23;
  bool bVar24;
  int local_407c [2];
  ulonglong auStack_4074 [1022];
  uint auStack_2084 [2065];
  
  if (param_5 == 0) {
    uVar8 = 1;
  }
  else {
    uVar7 = (short)(((int)param_5 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar15 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar8 = 0x10;
    if (uVar15 < 0x10) {
      uVar8 = uVar15;
    }
  }
  uVar9 = -uVar8 & ((ushort)(((short)((param_5 & 0xffff) >> 3) + 1) - (ushort)((param_5 & 7) == 0))
                   + uVar8) - 1;
  uVar3 = uVar9 & 0xffff;
  uVar4 = (ulonglong)uVar3;
  uVar19 = uVar3 >> 2;
  uVar5 = (ulonglong)uVar19;
  uVar8 = *(uint *)(param_2 + uVar5 * 4 + -4);
  uVar15 = *(uint *)(param_3 + uVar5 * 4 + -4);
  if (((int)uVar8 < 0) && ((short)uVar9 != 0)) {
    if (uVar3 == 4) {
      uVar9 = 1;
      uVar22 = 0;
    }
    else {
      uVar9 = 1;
      uVar22 = 0;
      do {
        uVar14 = *(uint *)(param_2 + uVar22 * 4);
        *(uint *)(param_4 + uVar22 * 4) = uVar9 + ~uVar14;
        uVar14 = (uint)CARRY4(uVar9,~uVar14);
        uVar9 = (uint)CARRY4(~*(uint *)(param_2 + uVar22 * 4 + 4),uVar14);
        *(uint *)(param_4 + uVar22 * 4 + 4) = ~*(uint *)(param_2 + uVar22 * 4 + 4) + uVar14;
        uVar22 = uVar22 + 2;
      } while ((uVar19 & 0x1ffe) != uVar22);
      if ((uVar19 & 1) == 0) goto LAB_140013e97;
    }
    *(uint *)(param_4 + uVar22 * 4) = uVar9 + ~*(uint *)(param_2 + uVar22 * 4);
  }
LAB_140013e97:
  if ((int)uVar15 < 0) {
    piVar13 = (int *)(param_4 + uVar4);
    if (uVar4 == 0) {
      if ((int)uVar8 < 0) {
        param_2 = param_4;
      }
      param_3 = (uchar *)piVar13;
      goto LAB_140013fb0;
    }
    if (uVar3 == 4) {
      bVar24 = true;
      uVar22 = 0;
LAB_140013f37:
      piVar13[uVar22] = (uint)bVar24 + ~*(uint *)(param_3 + uVar22 * 4);
    }
    else {
      bVar24 = true;
      uVar22 = 0;
      do {
        uVar3 = *(uint *)(param_3 + uVar22 * 4);
        *(uint *)(param_4 + uVar22 * 4 + uVar4) = (uint)bVar24 + ~uVar3;
        uVar3 = (uint)CARRY4((uint)bVar24,~uVar3);
        bVar24 = CARRY4(~*(uint *)(param_3 + uVar22 * 4 + 4),uVar3);
        *(uint *)(param_4 + uVar22 * 4 + uVar4 + 4) = ~*(uint *)(param_3 + uVar22 * 4 + 4) + uVar3;
        uVar22 = uVar22 + 2;
      } while ((uVar19 & 0x1ffe) != uVar22);
      if ((uVar19 & 1) != 0) goto LAB_140013f37;
    }
    if ((int)uVar8 < 0) {
      param_2 = param_4;
    }
  }
  else {
    if ((int)uVar8 < 0) {
      param_2 = param_4;
    }
    piVar13 = (int *)param_3;
    if (uVar4 == 0) goto LAB_140013fb0;
  }
  uVar3 = (uint)(uVar4 - 4);
  puVar10 = param_1;
  if ((~uVar3 & 0x1c) != 0) {
    uVar22 = (ulonglong)(((uint)(uVar4 - 4 >> 2) & 0x3fffffff) + 1 & 7);
    do {
      puVar10[0] = '\0';
      puVar10[1] = '\0';
      puVar10[2] = '\0';
      puVar10[3] = '\0';
      puVar10 = puVar10 + 4;
      uVar22 = uVar22 - 1;
    } while (uVar22 != 0);
  }
  param_3 = (uchar *)piVar13;
  if (0x1b < uVar3) {
    do {
      puVar10[0] = '\0';
      puVar10[1] = '\0';
      puVar10[2] = '\0';
      puVar10[3] = '\0';
      puVar10[4] = '\0';
      puVar10[5] = '\0';
      puVar10[6] = '\0';
      puVar10[7] = '\0';
      puVar10[8] = '\0';
      puVar10[9] = '\0';
      puVar10[10] = '\0';
      puVar10[0xb] = '\0';
      puVar10[0xc] = '\0';
      puVar10[0xd] = '\0';
      puVar10[0xe] = '\0';
      puVar10[0xf] = '\0';
      puVar10[0x10] = '\0';
      puVar10[0x11] = '\0';
      puVar10[0x12] = '\0';
      puVar10[0x13] = '\0';
      puVar10[0x14] = '\0';
      puVar10[0x15] = '\0';
      puVar10[0x16] = '\0';
      puVar10[0x17] = '\0';
      puVar10[0x18] = '\0';
      puVar10[0x19] = '\0';
      puVar10[0x1a] = '\0';
      puVar10[0x1b] = '\0';
      puVar10[0x1c] = '\0';
      puVar10[0x1d] = '\0';
      puVar10[0x1e] = '\0';
      puVar10[0x1f] = '\0';
      puVar10 = puVar10 + 0x20;
    } while (puVar10 != param_1 + uVar4);
  }
LAB_140013fb0:
  uVar4 = uVar5 - 1;
  lVar17 = -(ulonglong)(uVar19 * 4);
  uVar22 = uVar5 - 2;
  while (uVar3 = *(uint *)((longlong)param_2 + (uVar22 + 1) * 4), uVar3 == 0) {
    lVar17 = lVar17 + 4;
    uVar22 = uVar22 - 1;
    if (uVar22 == 0xfffffffffffffffe) goto LAB_140014046;
  }
  uVar9 = *(uint *)((longlong)param_3 + (uVar5 - 1) * 4);
  uVar11 = uVar4;
  if (uVar9 == 0) {
    do {
      uVar11 = uVar5;
      uVar9 = *(uint *)((longlong)param_3 + (uVar11 - 2) * 4);
      uVar5 = uVar11 - 1;
    } while (uVar9 == 0);
    uVar11 = uVar11 - 2;
  }
  if (uVar11 <= uVar22 + 1) {
    iVar2 = 0x1f;
    if (uVar9 != 0) {
      for (; uVar9 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar12 = (byte)iVar2 ^ 0x1f;
    bVar16 = (char)((' ' - bVar12) * '\x04') >> 2;
    if (uVar11 != 0) {
      if ((char)bVar16 < '\0') {
        uVar6 = uVar11 & 3;
        uVar20 = uVar11;
        if (uVar6 != 0) {
          do {
            auStack_2084[uVar20 + 3] = *(int *)((longlong)param_3 + uVar20 * 4) << (bVar12 & 0x1f);
            uVar20 = uVar20 - 1;
            uVar6 = uVar6 - 1;
          } while (uVar6 != 0);
        }
        if (3 < uVar11) {
          do {
            auStack_2084[uVar20 + 3] = *(int *)((longlong)param_3 + uVar20 * 4) << (bVar12 & 0x1f);
            auStack_2084[uVar20 + 2] =
                 *(int *)((longlong)param_3 + (uVar20 - 1) * 4) << (bVar12 & 0x1f);
            auStack_2084[uVar20 + 1] =
                 *(int *)((longlong)param_3 + (uVar20 - 2) * 4) << (bVar12 & 0x1f);
            auStack_2084[uVar20] = *(int *)((longlong)param_3 + (uVar20 - 3) * 4) << (bVar12 & 0x1f)
            ;
            uVar20 = uVar20 - 4;
          } while (uVar20 != 0);
        }
      }
      else {
        uVar9 = *(uint *)((longlong)param_3 + uVar11 * 4);
        uVar20 = uVar11;
        if ((uVar11 & 1) != 0) {
          uVar14 = uVar9 << (bVar12 & 0x1f);
          uVar9 = *(uint *)((longlong)param_3 + (uVar11 - 1) * 4);
          auStack_2084[uVar11 + 3] = uVar9 >> (bVar16 & 0x1f) | uVar14;
          uVar20 = uVar11 - 1;
        }
        if (uVar11 != 1) {
          do {
            uVar14 = *(uint *)((longlong)param_3 + (uVar20 - 1) * 4);
            auStack_2084[uVar20 + 3] = uVar14 >> (bVar16 & 0x1f) | uVar9 << (bVar12 & 0x1f);
            uVar9 = *(uint *)((longlong)param_3 + (uVar20 - 2) * 4);
            auStack_2084[uVar20 + 2] = uVar9 >> (bVar16 & 0x1f) | uVar14 << (bVar12 & 0x1f);
            uVar20 = uVar20 - 2;
          } while (uVar20 != 0);
        }
      }
    }
    auStack_2084[3] = *(int *)param_3 << (bVar12 & 0x1f);
    uVar9 = 0;
    if (-1 < (char)bVar16) {
      uVar9 = uVar3 >> (bVar16 & 0x1f);
    }
    *(uint *)((longlong)auStack_4074 + uVar22 * 4) = uVar9;
    if (uVar22 != 0xffffffffffffffff) {
      uVar20 = uVar22 + 1;
      uVar6 = uVar22;
      if ((uVar22 + 1 & 1) != 0) {
        uVar14 = uVar3 << (bVar12 & 0x1f);
        uVar3 = *(uint *)((longlong)param_2 + uVar22 * 4);
        uVar9 = 0;
        if (-1 < (char)bVar16) {
          uVar9 = uVar3 >> (bVar16 & 0x1f);
        }
        *(uint *)((longlong)auStack_4074 + (uVar22 - 1) * 4) = uVar9 | uVar14;
        uVar20 = uVar22;
      }
      while (uVar6 != 0) {
        uVar9 = *(uint *)((longlong)param_2 + (uVar20 - 1) * 4);
        uVar14 = uVar9 >> (bVar16 & 0x1f);
        if ((char)bVar16 < '\0') {
          uVar14 = 0;
        }
        *(uint *)((longlong)auStack_4074 + (uVar20 - 2) * 4) = uVar14 | uVar3 << (bVar12 & 0x1f);
        uVar3 = *(uint *)((longlong)param_2 + (uVar20 - 2) * 4);
        uVar14 = uVar3 >> (bVar16 & 0x1f);
        if ((char)bVar16 < '\0') {
          uVar14 = 0;
        }
        *(uint *)((longlong)auStack_4074 + (uVar20 - 3) * 4) = uVar9 << (bVar12 & 0x1f) | uVar14;
        uVar20 = uVar20 - 2;
        uVar6 = uVar20;
      }
    }
    local_407c[0] = *(int *)param_2 << (bVar12 & 0x1f);
    lVar23 = (uVar22 - uVar5) + 2;
    uVar22 = (ulonglong)auStack_2084[uVar11 + 3];
    uVar20 = uVar11 + 1 & 0xfffffffffffffffe;
    lVar17 = (longlong)auStack_4074 + (uVar5 * -4 - lVar17) + -8;
    do {
      uVar5 = *(ulonglong *)((longlong)auStack_4074 + (uVar11 + lVar23 + -2) * 4);
      if (uVar5 >> 0x20 == 0) {
        uVar6 = (uVar5 & 0xffffffff) / uVar22;
        uVar5 = (uVar5 & 0xffffffff) % uVar22;
        if (uVar11 == 0) goto LAB_140014440;
LAB_140014470:
        do {
          if ((uVar6 >> 0x20 == 0) &&
             (auStack_2084[uVar11 + 2] * uVar6 <=
              ((ulonglong)*(uint *)((longlong)auStack_4074 + (uVar11 + lVar23 + -3) * 4) |
              uVar5 << 0x20))) break;
          uVar6 = uVar6 - 1;
          uVar5 = uVar5 + uVar22;
        } while (uVar5 >> 0x20 == 0);
      }
      else {
        uVar6 = uVar5 / uVar22;
        uVar5 = uVar5 % uVar22;
        if (uVar11 != 0) goto LAB_140014470;
LAB_140014440:
        do {
          if (uVar6 >> 0x20 == 0) break;
          uVar6 = uVar6 - 1;
          uVar5 = uVar5 + uVar22;
        } while (uVar5 >> 0x20 == 0);
      }
      lVar18 = (longlong)auStack_4074 + (lVar23 + -2) * 4;
      lVar21 = 0;
      uVar5 = 0;
      if (uVar11 == 0) {
LAB_14001452a:
        uVar3 = auStack_2084[uVar5 + 3];
        lVar21 = (ulonglong)*(uint *)(lVar18 + uVar5 * 4) - ((uVar3 * uVar6 & 0xffffffff) + lVar21);
        *(int *)(lVar18 + uVar5 * 4) = (int)lVar21;
        lVar21 = (uVar3 * uVar6 >> 0x20) - (lVar21 >> 0x20);
      }
      else {
        do {
          uVar3 = auStack_2084[uVar5 + 3];
          lVar18 = (ulonglong)*(uint *)(lVar17 + uVar5 * 4) -
                   ((uVar3 * uVar6 & 0xffffffff) + lVar21);
          *(int *)(lVar17 + uVar5 * 4) = (int)lVar18;
          uVar9 = auStack_2084[uVar5 + 4];
          lVar18 = (ulonglong)*(uint *)(lVar17 + 4 + uVar5 * 4) -
                   ((uVar9 * uVar6 & 0xffffffff) + ((uVar3 * uVar6 >> 0x20) - (lVar18 >> 0x20)));
          *(int *)(lVar17 + 4 + uVar5 * 4) = (int)lVar18;
          lVar21 = (uVar9 * uVar6 >> 0x20) - (lVar18 >> 0x20);
          uVar5 = uVar5 + 2;
        } while (uVar20 != uVar5);
        lVar18 = (longlong)auStack_4074 + (lVar23 + -2) * 4;
        if ((uVar11 + 1 & 1) != 0) goto LAB_14001452a;
      }
      lVar21 = (ulonglong)*(uint *)((longlong)auStack_4074 + (uVar11 + lVar23 + -1) * 4) - lVar21;
      *(int *)((longlong)auStack_4074 + (uVar11 + lVar23 + -1) * 4) = (int)lVar21;
      *(int *)(param_1 + lVar23 * 4) = (int)uVar6;
      if (lVar21 < 0) {
        *(int *)(param_1 + lVar23 * 4) = (int)uVar6 + -1;
        uVar6 = 0;
        uVar5 = 0;
        if (uVar11 == 0) {
LAB_1400143e0:
          uVar6 = (ulonglong)auStack_2084[uVar5 + 3] + (ulonglong)*(uint *)(lVar18 + uVar5 * 4) +
                  uVar6;
          *(int *)(lVar18 + uVar5 * 4) = (int)uVar6;
          uVar6 = uVar6 >> 0x20;
        }
        else {
          do {
            uVar6 = (ulonglong)auStack_2084[uVar5 + 3] + *(uint *)(lVar17 + uVar5 * 4) + uVar6;
            *(int *)(lVar17 + uVar5 * 4) = (int)uVar6;
            uVar6 = (ulonglong)auStack_2084[uVar5 + 4] +
                    (ulonglong)*(uint *)(lVar17 + 4 + uVar5 * 4) + (uVar6 >> 0x20);
            *(int *)(lVar17 + 4 + uVar5 * 4) = (int)uVar6;
            uVar6 = uVar6 >> 0x20;
            uVar5 = uVar5 + 2;
          } while (uVar20 != uVar5);
          if ((uVar11 + 1 & 1) != 0) goto LAB_1400143e0;
        }
        piVar13 = (int *)((longlong)auStack_4074 + (uVar11 + lVar23 + -1) * 4);
        *piVar13 = *piVar13 + (int)uVar6;
      }
      lVar17 = lVar17 + -4;
      bVar24 = lVar23 != 0;
      lVar23 = lVar23 + -1;
    } while (bVar24);
  }
LAB_140014046:
  uVar15 = uVar15 ^ uVar8;
  uVar5 = (ulonglong)uVar15;
  if ((int)uVar15 < 0) {
    if (uVar4 == 0) {
      bVar24 = true;
      uVar5 = 0;
    }
    else {
      bVar24 = true;
      uVar5 = 0;
      do {
        uVar8 = *(uint *)(param_1 + uVar5 * 4);
        uVar15 = *(uint *)(param_1 + uVar5 * 4 + 4);
        *(uint *)(param_1 + uVar5 * 4) = (uint)bVar24 + ~uVar8;
        uVar8 = (uint)CARRY4((uint)bVar24,~uVar8);
        bVar24 = CARRY4(~uVar15,uVar8);
        *(uint *)(param_1 + uVar5 * 4 + 4) = ~uVar15 + uVar8;
        uVar5 = uVar5 + 2;
      } while ((uVar19 & 0x1ffe) != uVar5);
      if ((uVar19 & 1) == 0) goto LAB_14001412f;
    }
    *(uint *)(param_1 + uVar5 * 4) = (uint)bVar24 + ~*(uint *)(param_1 + uVar5 * 4);
  }
LAB_14001412f:
  return (char)uVar5;
}

