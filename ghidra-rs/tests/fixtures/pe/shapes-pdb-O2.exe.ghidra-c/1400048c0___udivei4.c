
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */

undefined1 __cdecl __udivei4(uchar *param_1,uchar *param_2,uchar *param_3,ulong64 param_4)

{
  int *piVar1;
  short sVar2;
  int iVar3;
  byte bVar4;
  ushort uVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  uchar *puVar11;
  uint uVar12;
  ulonglong uVar13;
  longlong lVar14;
  byte bVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  uint uVar18;
  longlong lVar19;
  bool bVar20;
  ulonglong uStack_4058;
  int local_404c;
  uint auStack_2054 [2053];
  
  if (param_4 == 0) {
    uVar6 = 1;
  }
  else {
    uVar5 = (short)(((int)param_4 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar12 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 0x10;
    if (uVar12 < 0x10) {
      uVar6 = uVar12;
    }
  }
  uVar6 = -uVar6 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0))
                   + uVar6) - 1;
  uVar12 = uVar6 & 0xffff;
  uVar7 = (ulonglong)(uVar12 >> 2);
  if ((short)uVar6 != 0) {
    uVar16 = (ulonglong)uVar12 - 4;
    uVar6 = (uint)uVar16;
    puVar11 = param_1;
    if ((~uVar6 & 0x1c) != 0) {
      uVar16 = (ulonglong)(((uint)(uVar16 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        puVar11[0] = '\0';
        puVar11[1] = '\0';
        puVar11[2] = '\0';
        puVar11[3] = '\0';
        puVar11 = puVar11 + 4;
        uVar16 = uVar16 - 1;
      } while (uVar16 != 0);
    }
    if (0x1b < uVar6) {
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
      } while (puVar11 != param_1 + uVar12);
    }
  }
  uVar16 = uVar7 - 1;
  uVar6 = *(uint *)(param_2 + uVar7 * 4 + -4);
  uVar8 = uVar16;
  if (uVar6 == 0) {
    do {
      if (uVar8 == 0) goto LAB_140004a05;
      uVar6 = *(uint *)(param_2 + uVar8 * 4 + -4);
      uVar8 = uVar8 - 1;
    } while (uVar6 == 0);
  }
  uVar12 = *(uint *)(param_3 + uVar7 * 4 + -4);
  while (uVar12 == 0) {
    lVar10 = uVar16 * 4;
    uVar16 = uVar16 - 1;
    uVar12 = *(uint *)(param_3 + lVar10 + -4);
  }
  uVar7 = (ulonglong)uVar12;
  lVar10 = uVar8 - uVar16;
  if (uVar16 <= uVar8) {
    iVar3 = 0x1f;
    if (uVar12 != 0) {
      for (; uVar12 >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar4 = (byte)iVar3 ^ 0x1f;
    bVar15 = (char)((' ' - bVar4) * '\x04') >> 2;
    if (uVar16 != 0) {
      if ((char)bVar15 < '\0') {
        uVar13 = uVar16 & 3;
        uVar7 = uVar16;
        if (uVar13 != 0) {
          do {
            auStack_2054[uVar7 + 3] = *(int *)(param_3 + uVar7 * 4) << (bVar4 & 0x1f);
            uVar7 = uVar7 - 1;
            uVar13 = uVar13 - 1;
          } while (uVar13 != 0);
        }
        if (3 < uVar16) {
          do {
            auStack_2054[uVar7 + 3] = *(int *)(param_3 + uVar7 * 4) << (bVar4 & 0x1f);
            auStack_2054[uVar7 + 2] = *(int *)(param_3 + uVar7 * 4 + -4) << (bVar4 & 0x1f);
            auStack_2054[uVar7 + 1] = *(int *)(param_3 + uVar7 * 4 + -8) << (bVar4 & 0x1f);
            auStack_2054[uVar7] = *(int *)(param_3 + uVar7 * 4 + -0xc) << (bVar4 & 0x1f);
            uVar7 = uVar7 - 4;
          } while (uVar7 != 0);
        }
      }
      else {
        uVar12 = *(uint *)(param_3 + uVar16 * 4);
        uVar7 = uVar16;
        if ((uVar16 & 1) != 0) {
          uVar18 = uVar12 << (bVar4 & 0x1f);
          uVar12 = *(uint *)(param_3 + uVar16 * 4 + -4);
          auStack_2054[uVar16 + 3] = uVar12 >> (bVar15 & 0x1f) | uVar18;
          uVar7 = uVar16 - 1;
        }
        if (uVar16 != 1) {
          do {
            uVar18 = *(uint *)(param_3 + uVar7 * 4 + -4);
            auStack_2054[uVar7 + 3] = uVar18 >> (bVar15 & 0x1f) | uVar12 << (bVar4 & 0x1f);
            uVar12 = *(uint *)(param_3 + uVar7 * 4 + -8);
            auStack_2054[uVar7 + 2] = uVar12 >> (bVar15 & 0x1f) | uVar18 << (bVar4 & 0x1f);
            uVar7 = uVar7 - 2;
          } while (uVar7 != 0);
        }
      }
    }
    auStack_2054[3] = *(int *)param_3 << (bVar4 & 0x1f);
    uVar12 = 0;
    if (-1 < (char)bVar15) {
      uVar12 = uVar6 >> (bVar15 & 0x1f);
    }
    *(uint *)((longlong)&uStack_4058 + (uVar8 + 4) * 4) = uVar12;
    if (uVar8 != 0) {
      if ((char)bVar15 < '\0') {
        uVar13 = uVar8 & 3;
        uVar7 = uVar8;
        if (uVar13 != 0) {
          do {
            *(int *)((longlong)&uStack_4058 + (uVar7 + 3) * 4) =
                 *(int *)(param_2 + uVar7 * 4) << (bVar4 & 0x1f);
            uVar7 = uVar7 - 1;
            uVar13 = uVar13 - 1;
          } while (uVar13 != 0);
        }
        if (3 < uVar8) {
          do {
            *(int *)((longlong)&uStack_4058 + (uVar7 + 3) * 4) =
                 *(int *)(param_2 + uVar7 * 4) << (bVar4 & 0x1f);
            *(int *)((longlong)&uStack_4058 + (uVar7 + 2) * 4) =
                 *(int *)(param_2 + uVar7 * 4 + -4) << (bVar4 & 0x1f);
            *(int *)((longlong)&uStack_4058 + (uVar7 + 1) * 4) =
                 *(int *)(param_2 + uVar7 * 4 + -8) << (bVar4 & 0x1f);
            *(int *)((longlong)&uStack_4058 + uVar7 * 4) =
                 *(int *)(param_2 + uVar7 * 4 + -0xc) << (bVar4 & 0x1f);
            uVar7 = uVar7 - 4;
          } while (uVar7 != 0);
        }
      }
      else {
        uVar7 = uVar8;
        if ((uVar8 & 1) != 0) {
          uVar12 = uVar6 << (bVar4 & 0x1f);
          uVar6 = *(uint *)(param_2 + uVar8 * 4 + -4);
          *(uint *)((longlong)&uStack_4058 + (uVar8 + 3) * 4) = uVar6 >> (bVar15 & 0x1f) | uVar12;
          uVar7 = uVar8 - 1;
        }
        if (uVar8 != 1) {
          do {
            uVar12 = *(uint *)(param_2 + uVar7 * 4 + -4);
            *(uint *)((longlong)&uStack_4058 + (uVar7 + 3) * 4) =
                 uVar12 >> (bVar15 & 0x1f) | uVar6 << (bVar4 & 0x1f);
            uVar6 = *(uint *)(param_2 + uVar7 * 4 + -8);
            *(uint *)((longlong)&uStack_4058 + (uVar7 + 2) * 4) =
                 uVar6 >> (bVar15 & 0x1f) | uVar12 << (bVar4 & 0x1f);
            uVar7 = uVar7 - 2;
          } while (uVar7 != 0);
        }
      }
    }
    local_404c = *(int *)param_2 << (bVar4 & 0x1f);
    uVar13 = (ulonglong)auStack_2054[uVar16 + 3];
    uVar17 = uVar16 + 1 & 0xfffffffffffffffe;
    lVar9 = (longlong)&uStack_4058 + (uVar8 + (4 - uVar16)) * 4;
    do {
      uVar8 = *(ulonglong *)((longlong)&uStack_4058 + (uVar16 + lVar10 + 3) * 4);
      if (uVar8 >> 0x20 == 0) {
        uVar7 = (uVar8 & 0xffffffff) / uVar13;
        uVar8 = (uVar8 & 0xffffffff) % uVar13;
        if (uVar16 == 0) goto LAB_140004d70;
LAB_140004da0:
        do {
          if ((uVar7 >> 0x20 == 0) &&
             (auStack_2054[uVar16 + 2] * uVar7 <=
              ((ulonglong)*(uint *)((longlong)&uStack_4058 + (uVar16 + lVar10 + 2) * 4) |
              uVar8 << 0x20))) break;
          uVar7 = uVar7 - 1;
          uVar8 = uVar8 + uVar13;
        } while (uVar8 >> 0x20 == 0);
      }
      else {
        uVar7 = uVar8 / uVar13;
        uVar8 = uVar8 % uVar13;
        if (uVar16 != 0) goto LAB_140004da0;
LAB_140004d70:
        do {
          if (uVar7 >> 0x20 == 0) break;
          uVar7 = uVar7 - 1;
          uVar8 = uVar8 + uVar13;
        } while (uVar8 >> 0x20 == 0);
      }
      lVar14 = (longlong)&uStack_4058 + (lVar10 + 3) * 4;
      if (uVar16 == 0) {
        lVar19 = 0;
        uVar8 = 0;
LAB_140004e66:
        uVar6 = auStack_2054[uVar8 + 3];
        lVar19 = (ulonglong)*(uint *)(lVar14 + uVar8 * 4) - ((uVar6 * uVar7 & 0xffffffff) + lVar19);
        *(int *)(lVar14 + uVar8 * 4) = (int)lVar19;
        lVar19 = (uVar6 * uVar7 >> 0x20) - (lVar19 >> 0x20);
      }
      else {
        lVar19 = 0;
        uVar8 = 0;
        do {
          uVar6 = auStack_2054[uVar8 + 3];
          uVar12 = *(uint *)(lVar9 + uVar8 * 4);
          lVar14 = (ulonglong)*(uint *)(lVar9 + (uVar8 - 1) * 4) -
                   ((uVar6 * uVar7 & 0xffffffff) + lVar19);
          *(int *)(lVar9 + (uVar8 - 1) * 4) = (int)lVar14;
          uVar18 = auStack_2054[uVar8 + 4];
          lVar14 = (ulonglong)uVar12 -
                   ((uVar18 * uVar7 & 0xffffffff) + ((uVar6 * uVar7 >> 0x20) - (lVar14 >> 0x20)));
          *(int *)(lVar9 + uVar8 * 4) = (int)lVar14;
          lVar19 = (uVar18 * uVar7 >> 0x20) - (lVar14 >> 0x20);
          uVar8 = uVar8 + 2;
        } while (uVar17 != uVar8);
        lVar14 = (longlong)&uStack_4058 + (lVar10 + 3) * 4;
        if ((uVar16 + 1 & 1) != 0) goto LAB_140004e66;
      }
      lVar19 = (ulonglong)*(uint *)((longlong)&uStack_4058 + (uVar16 + lVar10 + 4) * 4) - lVar19;
      *(int *)((longlong)&uStack_4058 + (uVar16 + lVar10 + 4) * 4) = (int)lVar19;
      *(int *)(param_1 + lVar10 * 4) = (int)uVar7;
      if (lVar19 < 0) {
        *(int *)(param_1 + lVar10 * 4) = (int)uVar7 + -1;
        if (uVar16 == 0) {
          uVar8 = 0;
          uVar7 = 0;
LAB_140004d12:
          uVar8 = (ulonglong)auStack_2054[uVar7 + 3] + (ulonglong)*(uint *)(lVar14 + uVar7 * 4) +
                  uVar8;
          *(int *)(lVar14 + uVar7 * 4) = (int)uVar8;
          uVar8 = uVar8 >> 0x20;
        }
        else {
          uVar8 = 0;
          uVar7 = 0;
          do {
            uVar6 = *(uint *)(lVar9 + uVar7 * 4);
            uVar8 = (ulonglong)auStack_2054[uVar7 + 3] + *(uint *)(lVar9 + (uVar7 - 1) * 4) + uVar8;
            *(int *)(lVar9 + (uVar7 - 1) * 4) = (int)uVar8;
            uVar8 = (ulonglong)auStack_2054[uVar7 + 4] + (ulonglong)uVar6 + (uVar8 >> 0x20);
            *(int *)(lVar9 + uVar7 * 4) = (int)uVar8;
            uVar8 = uVar8 >> 0x20;
            uVar7 = uVar7 + 2;
          } while (uVar17 != uVar7);
          if ((uVar16 + 1 & 1) != 0) goto LAB_140004d12;
        }
        piVar1 = (int *)((longlong)&uStack_4058 + (uVar16 + lVar10 + 4) * 4);
        *piVar1 = *piVar1 + (int)uVar8;
      }
      lVar9 = lVar9 + -4;
      bVar20 = lVar10 != 0;
      lVar10 = lVar10 + -1;
    } while (bVar20);
  }
LAB_140004a05:
  return (char)uVar7;
}

