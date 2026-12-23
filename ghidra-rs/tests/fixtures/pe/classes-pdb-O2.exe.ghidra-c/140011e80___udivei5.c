
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */

undefined1 __cdecl
__udivei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,ulong64 param_5)

{
  int *piVar1;
  short sVar2;
  int iVar3;
  byte bVar4;
  ulonglong uVar5;
  ushort uVar6;
  uint uVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  longlong lVar11;
  uint uVar12;
  uchar *puVar13;
  ulonglong uVar14;
  longlong lVar15;
  byte bVar16;
  ulonglong uVar17;
  uint uVar18;
  longlong lVar19;
  bool bVar20;
  ulonglong uStack_4054;
  int local_4048;
  uint auStack_2050 [2052];
  
  if (param_5 == 0) {
    uVar7 = 1;
  }
  else {
    uVar6 = (short)(((int)param_5 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar12 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 0x10;
    if (uVar12 < 0x10) {
      uVar7 = uVar12;
    }
  }
  uVar7 = -uVar7 & ((ushort)(((short)((param_5 & 0xffff) >> 3) + 1) - (ushort)((param_5 & 7) == 0))
                   + uVar7) - 1;
  uVar12 = uVar7 & 0xffff;
  uVar5 = (ulonglong)(uVar12 >> 2);
  if ((short)uVar7 != 0) {
    uVar10 = (ulonglong)uVar12 - 4;
    uVar7 = (uint)uVar10;
    puVar13 = param_1;
    if ((~uVar7 & 0x1c) != 0) {
      uVar10 = (ulonglong)(((uint)(uVar10 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        puVar13[0] = '\0';
        puVar13[1] = '\0';
        puVar13[2] = '\0';
        puVar13[3] = '\0';
        puVar13 = puVar13 + 4;
        uVar10 = uVar10 - 1;
      } while (uVar10 != 0);
    }
    if (0x1b < uVar7) {
      do {
        puVar13[0] = '\0';
        puVar13[1] = '\0';
        puVar13[2] = '\0';
        puVar13[3] = '\0';
        puVar13[4] = '\0';
        puVar13[5] = '\0';
        puVar13[6] = '\0';
        puVar13[7] = '\0';
        puVar13[8] = '\0';
        puVar13[9] = '\0';
        puVar13[10] = '\0';
        puVar13[0xb] = '\0';
        puVar13[0xc] = '\0';
        puVar13[0xd] = '\0';
        puVar13[0xe] = '\0';
        puVar13[0xf] = '\0';
        puVar13[0x10] = '\0';
        puVar13[0x11] = '\0';
        puVar13[0x12] = '\0';
        puVar13[0x13] = '\0';
        puVar13[0x14] = '\0';
        puVar13[0x15] = '\0';
        puVar13[0x16] = '\0';
        puVar13[0x17] = '\0';
        puVar13[0x18] = '\0';
        puVar13[0x19] = '\0';
        puVar13[0x1a] = '\0';
        puVar13[0x1b] = '\0';
        puVar13[0x1c] = '\0';
        puVar13[0x1d] = '\0';
        puVar13[0x1e] = '\0';
        puVar13[0x1f] = '\0';
        puVar13 = puVar13 + 0x20;
      } while (puVar13 != param_1 + uVar12);
    }
  }
  uVar10 = uVar5 - 1;
  uVar7 = *(uint *)(param_2 + uVar5 * 4 + -4);
  uVar8 = uVar10;
  if (uVar7 == 0) {
    do {
      if (uVar8 == 0) goto LAB_140011fd5;
      uVar7 = *(uint *)(param_2 + uVar8 * 4 + -4);
      uVar8 = uVar8 - 1;
    } while (uVar7 == 0);
  }
  uVar12 = *(uint *)(param_3 + uVar5 * 4 + -4);
  while (uVar12 == 0) {
    lVar11 = uVar10 * 4;
    uVar10 = uVar10 - 1;
    uVar12 = *(uint *)(param_3 + lVar11 + -4);
  }
  uVar5 = (ulonglong)uVar12;
  lVar11 = uVar8 - uVar10;
  if (uVar10 <= uVar8) {
    iVar3 = 0x1f;
    if (uVar12 != 0) {
      for (; uVar12 >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar4 = (byte)iVar3 ^ 0x1f;
    bVar16 = (char)((' ' - bVar4) * '\x04') >> 2;
    if (uVar10 != 0) {
      if ((char)bVar16 < '\0') {
        uVar14 = uVar10 & 3;
        uVar5 = uVar10;
        if (uVar14 != 0) {
          do {
            auStack_2050[uVar5 + 3] = *(int *)(param_3 + uVar5 * 4) << (bVar4 & 0x1f);
            uVar5 = uVar5 - 1;
            uVar14 = uVar14 - 1;
          } while (uVar14 != 0);
        }
        if (3 < uVar10) {
          do {
            auStack_2050[uVar5 + 3] = *(int *)(param_3 + uVar5 * 4) << (bVar4 & 0x1f);
            auStack_2050[uVar5 + 2] = *(int *)(param_3 + uVar5 * 4 + -4) << (bVar4 & 0x1f);
            auStack_2050[uVar5 + 1] = *(int *)(param_3 + uVar5 * 4 + -8) << (bVar4 & 0x1f);
            auStack_2050[uVar5] = *(int *)(param_3 + uVar5 * 4 + -0xc) << (bVar4 & 0x1f);
            uVar5 = uVar5 - 4;
          } while (uVar5 != 0);
        }
      }
      else {
        uVar12 = *(uint *)(param_3 + uVar10 * 4);
        uVar5 = uVar10;
        if ((uVar10 & 1) != 0) {
          uVar18 = uVar12 << (bVar4 & 0x1f);
          uVar12 = *(uint *)(param_3 + uVar10 * 4 + -4);
          auStack_2050[uVar10 + 3] = uVar12 >> (bVar16 & 0x1f) | uVar18;
          uVar5 = uVar10 - 1;
        }
        if (uVar10 != 1) {
          do {
            uVar18 = *(uint *)(param_3 + uVar5 * 4 + -4);
            auStack_2050[uVar5 + 3] = uVar18 >> (bVar16 & 0x1f) | uVar12 << (bVar4 & 0x1f);
            uVar12 = *(uint *)(param_3 + uVar5 * 4 + -8);
            auStack_2050[uVar5 + 2] = uVar12 >> (bVar16 & 0x1f) | uVar18 << (bVar4 & 0x1f);
            uVar5 = uVar5 - 2;
          } while (uVar5 != 0);
        }
      }
    }
    auStack_2050[3] = *(int *)param_3 << (bVar4 & 0x1f);
    uVar12 = 0;
    if (-1 < (char)bVar16) {
      uVar12 = uVar7 >> (bVar16 & 0x1f);
    }
    *(uint *)((longlong)&uStack_4054 + (uVar8 + 4) * 4) = uVar12;
    if (uVar8 != 0) {
      if ((char)bVar16 < '\0') {
        uVar14 = uVar8 & 3;
        uVar5 = uVar8;
        if (uVar14 != 0) {
          do {
            *(int *)((longlong)&uStack_4054 + (uVar5 + 3) * 4) =
                 *(int *)(param_2 + uVar5 * 4) << (bVar4 & 0x1f);
            uVar5 = uVar5 - 1;
            uVar14 = uVar14 - 1;
          } while (uVar14 != 0);
        }
        if (3 < uVar8) {
          do {
            *(int *)((longlong)&uStack_4054 + (uVar5 + 3) * 4) =
                 *(int *)(param_2 + uVar5 * 4) << (bVar4 & 0x1f);
            *(int *)((longlong)&uStack_4054 + (uVar5 + 2) * 4) =
                 *(int *)(param_2 + uVar5 * 4 + -4) << (bVar4 & 0x1f);
            *(int *)((longlong)&uStack_4054 + (uVar5 + 1) * 4) =
                 *(int *)(param_2 + uVar5 * 4 + -8) << (bVar4 & 0x1f);
            *(int *)((longlong)&uStack_4054 + uVar5 * 4) =
                 *(int *)(param_2 + uVar5 * 4 + -0xc) << (bVar4 & 0x1f);
            uVar5 = uVar5 - 4;
          } while (uVar5 != 0);
        }
      }
      else {
        uVar5 = uVar8;
        if ((uVar8 & 1) != 0) {
          uVar12 = uVar7 << (bVar4 & 0x1f);
          uVar7 = *(uint *)(param_2 + uVar8 * 4 + -4);
          *(uint *)((longlong)&uStack_4054 + (uVar8 + 3) * 4) = uVar7 >> (bVar16 & 0x1f) | uVar12;
          uVar5 = uVar8 - 1;
        }
        if (uVar8 != 1) {
          do {
            uVar12 = *(uint *)(param_2 + uVar5 * 4 + -4);
            *(uint *)((longlong)&uStack_4054 + (uVar5 + 3) * 4) =
                 uVar12 >> (bVar16 & 0x1f) | uVar7 << (bVar4 & 0x1f);
            uVar7 = *(uint *)(param_2 + uVar5 * 4 + -8);
            *(uint *)((longlong)&uStack_4054 + (uVar5 + 2) * 4) =
                 uVar7 >> (bVar16 & 0x1f) | uVar12 << (bVar4 & 0x1f);
            uVar5 = uVar5 - 2;
          } while (uVar5 != 0);
        }
      }
    }
    local_4048 = *(int *)param_2 << (bVar4 & 0x1f);
    uVar14 = (ulonglong)auStack_2050[uVar10 + 3];
    uVar17 = uVar10 + 1 & 0xfffffffffffffffe;
    lVar9 = (longlong)&uStack_4054 + (uVar8 + (4 - uVar10)) * 4;
    do {
      uVar8 = *(ulonglong *)((longlong)&uStack_4054 + (uVar10 + lVar11 + 3) * 4);
      if (uVar8 >> 0x20 == 0) {
        uVar5 = (uVar8 & 0xffffffff) / uVar14;
        uVar8 = (uVar8 & 0xffffffff) % uVar14;
        if (uVar10 == 0) goto LAB_140012340;
LAB_140012370:
        do {
          if ((uVar5 >> 0x20 == 0) &&
             (auStack_2050[uVar10 + 2] * uVar5 <=
              ((ulonglong)*(uint *)((longlong)&uStack_4054 + (uVar10 + lVar11 + 2) * 4) |
              uVar8 << 0x20))) break;
          uVar5 = uVar5 - 1;
          uVar8 = uVar8 + uVar14;
        } while (uVar8 >> 0x20 == 0);
      }
      else {
        uVar5 = uVar8 / uVar14;
        uVar8 = uVar8 % uVar14;
        if (uVar10 != 0) goto LAB_140012370;
LAB_140012340:
        do {
          if (uVar5 >> 0x20 == 0) break;
          uVar5 = uVar5 - 1;
          uVar8 = uVar8 + uVar14;
        } while (uVar8 >> 0x20 == 0);
      }
      lVar15 = (longlong)&uStack_4054 + (lVar11 + 3) * 4;
      if (uVar10 == 0) {
        lVar19 = 0;
        uVar8 = 0;
LAB_140012436:
        uVar7 = auStack_2050[uVar8 + 3];
        lVar19 = (ulonglong)*(uint *)(lVar15 + uVar8 * 4) - ((uVar7 * uVar5 & 0xffffffff) + lVar19);
        *(int *)(lVar15 + uVar8 * 4) = (int)lVar19;
        lVar19 = (uVar7 * uVar5 >> 0x20) - (lVar19 >> 0x20);
      }
      else {
        lVar19 = 0;
        uVar8 = 0;
        do {
          uVar7 = auStack_2050[uVar8 + 3];
          uVar12 = *(uint *)(lVar9 + uVar8 * 4);
          lVar15 = (ulonglong)*(uint *)(lVar9 + (uVar8 - 1) * 4) -
                   ((uVar7 * uVar5 & 0xffffffff) + lVar19);
          *(int *)(lVar9 + (uVar8 - 1) * 4) = (int)lVar15;
          uVar18 = auStack_2050[uVar8 + 4];
          lVar15 = (ulonglong)uVar12 -
                   ((uVar18 * uVar5 & 0xffffffff) + ((uVar7 * uVar5 >> 0x20) - (lVar15 >> 0x20)));
          *(int *)(lVar9 + uVar8 * 4) = (int)lVar15;
          lVar19 = (uVar18 * uVar5 >> 0x20) - (lVar15 >> 0x20);
          uVar8 = uVar8 + 2;
        } while (uVar17 != uVar8);
        lVar15 = (longlong)&uStack_4054 + (lVar11 + 3) * 4;
        if ((uVar10 + 1 & 1) != 0) goto LAB_140012436;
      }
      lVar19 = (ulonglong)*(uint *)((longlong)&uStack_4054 + (uVar10 + lVar11 + 4) * 4) - lVar19;
      *(int *)((longlong)&uStack_4054 + (uVar10 + lVar11 + 4) * 4) = (int)lVar19;
      *(int *)(param_1 + lVar11 * 4) = (int)uVar5;
      if (lVar19 < 0) {
        *(int *)(param_1 + lVar11 * 4) = (int)uVar5 + -1;
        if (uVar10 == 0) {
          uVar8 = 0;
          uVar5 = 0;
LAB_1400122e7:
          uVar8 = (ulonglong)auStack_2050[uVar5 + 3] + (ulonglong)*(uint *)(lVar15 + uVar5 * 4) +
                  uVar8;
          *(int *)(lVar15 + uVar5 * 4) = (int)uVar8;
          uVar8 = uVar8 >> 0x20;
        }
        else {
          uVar8 = 0;
          uVar5 = 0;
          do {
            uVar7 = *(uint *)(lVar9 + uVar5 * 4);
            uVar8 = (ulonglong)auStack_2050[uVar5 + 3] + *(uint *)(lVar9 + (uVar5 - 1) * 4) + uVar8;
            *(int *)(lVar9 + (uVar5 - 1) * 4) = (int)uVar8;
            uVar8 = (ulonglong)auStack_2050[uVar5 + 4] + (ulonglong)uVar7 + (uVar8 >> 0x20);
            *(int *)(lVar9 + uVar5 * 4) = (int)uVar8;
            uVar8 = uVar8 >> 0x20;
            uVar5 = uVar5 + 2;
          } while (uVar17 != uVar5);
          if ((uVar10 + 1 & 1) != 0) goto LAB_1400122e7;
        }
        piVar1 = (int *)((longlong)&uStack_4054 + (uVar10 + lVar11 + 4) * 4);
        *piVar1 = *piVar1 + (int)uVar8;
      }
      lVar9 = lVar9 + -4;
      bVar20 = lVar11 != 0;
      lVar11 = lVar11 + -1;
    } while (bVar20);
  }
LAB_140011fd5:
  return (char)uVar5;
}

