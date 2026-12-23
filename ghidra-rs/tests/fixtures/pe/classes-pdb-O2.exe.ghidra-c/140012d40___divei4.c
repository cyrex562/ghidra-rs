
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */

undefined1 __cdecl __divei4(uchar *param_1,uchar *param_2,uchar *param_3,ulong64 param_4)

{
  longlong lVar1;
  int *piVar2;
  short sVar3;
  int iVar4;
  ulonglong uVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  uint uVar12;
  uint uVar13;
  uchar *puVar14;
  ulonglong uVar15;
  uint uVar16;
  longlong lVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  byte bVar20;
  longlong lVar21;
  uint uVar22;
  ulonglong uVar23;
  longlong lVar24;
  longlong lVar25;
  bool bVar26;
  uint local_4068;
  undefined8 local_4064;
  uint auStack_206c [2059];
  
  if (param_4 == 0) {
    uVar12 = 1;
  }
  else {
    uVar7 = (short)(((int)param_4 + 7U & 0x1fff8) >> 3) - 1;
    sVar3 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar3 == 0; sVar3 = sVar3 + -1) {
      }
    }
    uVar8 = 1 << (0x10 - ((byte)sVar3 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar12 = 0x10;
    if (uVar8 < 0x10) {
      uVar12 = uVar8;
    }
  }
  uVar13 = -uVar12 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0)
                              ) + uVar12) - 1;
  uVar10 = (ulonglong)uVar13 & 0xffff;
  uVar5 = uVar10 >> 2;
  uVar12 = *(uint *)(param_2 + uVar5 * 4 + -4);
  uVar8 = *(uint *)(param_3 + uVar5 * 4 + -4);
  uVar16 = (uint)uVar5;
  if (((int)uVar12 < 0) && ((short)uVar13 != 0)) {
    if ((int)uVar10 == 4) {
      bVar26 = true;
      uVar19 = 0;
    }
    else {
      bVar26 = true;
      uVar19 = 0;
      do {
        uVar9 = *(uint *)(param_2 + uVar19 * 4);
        uVar22 = *(uint *)(param_2 + uVar19 * 4 + 4);
        *(uint *)(param_2 + uVar19 * 4) = (uint)bVar26 + ~uVar9;
        uVar9 = (uint)CARRY4((uint)bVar26,~uVar9);
        bVar26 = CARRY4(~uVar22,uVar9);
        *(uint *)(param_2 + uVar19 * 4 + 4) = ~uVar22 + uVar9;
        uVar19 = uVar19 + 2;
      } while ((uVar16 & 0x1ffe) != uVar19);
      if ((uVar5 & 1) == 0) goto LAB_140012e48;
    }
    *(uint *)(param_2 + uVar19 * 4) = (uint)bVar26 + ~*(uint *)(param_2 + uVar19 * 4);
  }
LAB_140012e48:
  if ((int)uVar8 < 0 && (uVar13 & 0xffff) != 0) {
    if ((int)uVar10 == 4) {
      bVar26 = true;
      uVar19 = 0;
    }
    else {
      bVar26 = true;
      uVar19 = 0;
      do {
        uVar13 = *(uint *)(param_3 + uVar19 * 4);
        uVar9 = *(uint *)(param_3 + uVar19 * 4 + 4);
        *(uint *)(param_3 + uVar19 * 4) = (uint)bVar26 + ~uVar13;
        uVar13 = (uint)CARRY4((uint)bVar26,~uVar13);
        bVar26 = CARRY4(~uVar9,uVar13);
        *(uint *)(param_3 + uVar19 * 4 + 4) = ~uVar9 + uVar13;
        uVar19 = uVar19 + 2;
      } while ((uVar16 & 0x1ffe) != uVar19);
      if ((uVar5 & 1) == 0) goto LAB_140012eda;
    }
    *(uint *)(param_3 + uVar19 * 4) = (uint)bVar26 + ~*(uint *)(param_3 + uVar19 * 4);
LAB_140012eda:
    uVar13 = (uint)(uVar10 - 4);
    puVar14 = param_1;
    if ((~uVar13 & 0x1c) != 0) {
      uVar19 = (ulonglong)(((uint)(uVar10 - 4 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        puVar14[0] = '\0';
        puVar14[1] = '\0';
        puVar14[2] = '\0';
        puVar14[3] = '\0';
        puVar14 = puVar14 + 4;
        uVar19 = uVar19 - 1;
      } while (uVar19 != 0);
    }
    if (0x1b < uVar13) {
      do {
        puVar14[0] = '\0';
        puVar14[1] = '\0';
        puVar14[2] = '\0';
        puVar14[3] = '\0';
        puVar14[4] = '\0';
        puVar14[5] = '\0';
        puVar14[6] = '\0';
        puVar14[7] = '\0';
        puVar14[8] = '\0';
        puVar14[9] = '\0';
        puVar14[10] = '\0';
        puVar14[0xb] = '\0';
        puVar14[0xc] = '\0';
        puVar14[0xd] = '\0';
        puVar14[0xe] = '\0';
        puVar14[0xf] = '\0';
        puVar14[0x10] = '\0';
        puVar14[0x11] = '\0';
        puVar14[0x12] = '\0';
        puVar14[0x13] = '\0';
        puVar14[0x14] = '\0';
        puVar14[0x15] = '\0';
        puVar14[0x16] = '\0';
        puVar14[0x17] = '\0';
        puVar14[0x18] = '\0';
        puVar14[0x19] = '\0';
        puVar14[0x1a] = '\0';
        puVar14[0x1b] = '\0';
        puVar14[0x1c] = '\0';
        puVar14[0x1d] = '\0';
        puVar14[0x1e] = '\0';
        puVar14[0x1f] = '\0';
        puVar14 = puVar14 + 0x20;
      } while (puVar14 != param_1 + uVar10);
    }
  }
  else if ((uVar13 & 0xffff) != 0) goto LAB_140012eda;
  uVar10 = uVar5 - 1;
  uVar13 = *(uint *)(param_2 + uVar5 * 4 + -4);
  uVar19 = uVar10;
  if (uVar13 == 0) {
    do {
      if (uVar19 == 0) goto LAB_140012fb5;
      uVar13 = *(uint *)(param_2 + uVar19 * 4 + -4);
      uVar19 = uVar19 - 1;
    } while (uVar13 == 0);
  }
  uVar9 = *(uint *)(param_3 + uVar5 * 4 + -4);
  uVar15 = uVar10;
  if (uVar9 == 0) {
    do {
      uVar9 = *(uint *)(param_3 + uVar15 * 4 + -4);
      uVar15 = uVar15 - 1;
    } while (uVar9 == 0);
  }
  lVar24 = uVar19 - uVar15;
  if (uVar15 <= uVar19) {
    iVar4 = 0x1f;
    if (uVar9 != 0) {
      for (; uVar9 >> iVar4 == 0; iVar4 = iVar4 + -1) {
      }
    }
    bVar6 = (byte)iVar4 ^ 0x1f;
    bVar20 = (char)((' ' - bVar6) * '\x04') >> 2;
    if (uVar15 != 0) {
      if ((char)bVar20 < '\0') {
        uVar23 = uVar15 & 3;
        uVar18 = uVar15;
        if (uVar23 != 0) {
          do {
            auStack_206c[uVar18 + 3] = *(int *)(param_3 + uVar18 * 4) << (bVar6 & 0x1f);
            uVar18 = uVar18 - 1;
            uVar23 = uVar23 - 1;
          } while (uVar23 != 0);
        }
        if (3 < uVar15) {
          do {
            auStack_206c[uVar18 + 3] = *(int *)(param_3 + uVar18 * 4) << (bVar6 & 0x1f);
            auStack_206c[uVar18 + 2] = *(int *)(param_3 + uVar18 * 4 + -4) << (bVar6 & 0x1f);
            auStack_206c[uVar18 + 1] = *(int *)(param_3 + uVar18 * 4 + -8) << (bVar6 & 0x1f);
            auStack_206c[uVar18] = *(int *)(param_3 + uVar18 * 4 + -0xc) << (bVar6 & 0x1f);
            uVar18 = uVar18 - 4;
          } while (uVar18 != 0);
        }
      }
      else {
        uVar9 = *(uint *)(param_3 + uVar15 * 4);
        uVar18 = uVar15;
        if ((uVar15 & 1) != 0) {
          uVar22 = uVar9 << (bVar6 & 0x1f);
          uVar9 = *(uint *)(param_3 + uVar15 * 4 + -4);
          auStack_206c[uVar15 + 3] = uVar9 >> (bVar20 & 0x1f) | uVar22;
          uVar18 = uVar15 - 1;
        }
        if (uVar15 != 1) {
          do {
            uVar22 = *(uint *)(param_3 + uVar18 * 4 + -4);
            auStack_206c[uVar18 + 3] = uVar22 >> (bVar20 & 0x1f) | uVar9 << (bVar6 & 0x1f);
            uVar9 = *(uint *)(param_3 + uVar18 * 4 + -8);
            auStack_206c[uVar18 + 2] = uVar9 >> (bVar20 & 0x1f) | uVar22 << (bVar6 & 0x1f);
            uVar18 = uVar18 - 2;
          } while (uVar18 != 0);
        }
      }
    }
    auStack_206c[3] = *(int *)param_3 << (bVar6 & 0x1f);
    uVar9 = 0;
    if (-1 < (char)bVar20) {
      uVar9 = uVar13 >> (bVar20 & 0x1f);
    }
    *(uint *)((longlong)&local_4064 + uVar19 * 4 + 4) = uVar9;
    if (uVar19 != 0) {
      uVar18 = uVar19;
      if ((uVar19 & 1) != 0) {
        uVar22 = uVar13 << (bVar6 & 0x1f);
        uVar13 = *(uint *)(param_2 + uVar19 * 4 + -4);
        uVar9 = 0;
        if (-1 < (char)bVar20) {
          uVar9 = uVar13 >> (bVar20 & 0x1f);
        }
        *(uint *)((longlong)&local_4064 + uVar19 * 4) = uVar9 | uVar22;
        uVar18 = uVar19 - 1;
      }
      if (uVar19 != 1) {
        do {
          uVar9 = *(uint *)(param_2 + uVar18 * 4 + -4);
          uVar22 = uVar9 >> (bVar20 & 0x1f);
          if ((char)bVar20 < '\0') {
            uVar22 = 0;
          }
          *(uint *)((longlong)&local_4064 + uVar18 * 4) = uVar22 | uVar13 << (bVar6 & 0x1f);
          uVar13 = *(uint *)(param_2 + uVar18 * 4 + -8);
          uVar22 = uVar13 >> (bVar20 & 0x1f);
          if ((char)bVar20 < '\0') {
            uVar22 = 0;
          }
          (&local_4068)[uVar18] = uVar9 << (bVar6 & 0x1f) | uVar22;
          uVar18 = uVar18 - 2;
        } while (uVar18 != 0);
      }
    }
    local_4064._0_4_ = *(int *)param_2 << (bVar6 & 0x1f);
    lVar1 = uVar15 * 4 + -0x7c;
    uVar18 = (ulonglong)auStack_206c[uVar15 + 3];
    uVar23 = uVar15 + 1 & 0xfffffffffffffffe;
    lVar25 = (longlong)&local_4064 + uVar15 * -4 + uVar19 * 4 + 4;
    do {
      uVar19 = *(ulonglong *)((longlong)&local_4064 + lVar24 * 4 + uVar15 * 4);
      if (uVar19 >> 0x20 == 0) {
        uVar11 = (uVar19 & 0xffffffff) / uVar18;
        uVar19 = (uVar19 & 0xffffffff) % uVar18;
        if (uVar15 != 0) goto LAB_140013340;
LAB_140013310:
        do {
          if (uVar11 >> 0x20 == 0) break;
          uVar11 = uVar11 - 1;
          uVar19 = uVar19 + uVar18;
        } while (uVar19 >> 0x20 == 0);
      }
      else {
        uVar11 = uVar19 / uVar18;
        uVar19 = uVar19 % uVar18;
        if (uVar15 == 0) goto LAB_140013310;
LAB_140013340:
        do {
          if ((uVar11 >> 0x20 == 0) &&
             (auStack_206c[uVar15 + 2] * uVar11 <=
              ((ulonglong)(&local_4068)[uVar15 + lVar24] | uVar19 << 0x20))) break;
          uVar11 = uVar11 - 1;
          uVar19 = uVar19 + uVar18;
        } while (uVar19 >> 0x20 == 0);
      }
      lVar21 = (longlong)&local_4064 + lVar24 * 4;
      if (uVar15 == 0) {
        lVar17 = 0;
        uVar19 = 0;
LAB_140013415:
        uVar13 = auStack_206c[uVar19 + 3];
        lVar17 = (ulonglong)*(uint *)(lVar21 + uVar19 * 4) -
                 ((uVar13 * uVar11 & 0xffffffff) + lVar17);
        *(int *)(lVar21 + uVar19 * 4) = (int)lVar17;
        lVar17 = (uVar13 * uVar11 >> 0x20) - (lVar17 >> 0x20);
      }
      else {
        lVar17 = 0;
        uVar19 = 0;
        do {
          uVar13 = auStack_206c[uVar19 + 3];
          uVar9 = *(uint *)(lVar25 + uVar19 * 4);
          lVar21 = (ulonglong)*(uint *)(lVar25 + uVar19 * 4 + -4) -
                   ((uVar13 * uVar11 & 0xffffffff) + lVar17);
          *(int *)(lVar25 + uVar19 * 4 + -4) = (int)lVar21;
          uVar22 = auStack_206c[uVar19 + 4];
          lVar21 = (ulonglong)uVar9 -
                   ((uVar22 * uVar11 & 0xffffffff) + ((uVar13 * uVar11 >> 0x20) - (lVar21 >> 0x20)))
          ;
          *(int *)(lVar25 + uVar19 * 4) = (int)lVar21;
          lVar17 = (uVar22 * uVar11 >> 0x20) - (lVar21 >> 0x20);
          uVar19 = uVar19 + 2;
        } while (uVar23 != uVar19);
        lVar21 = (longlong)&local_4064 + lVar24 * 4;
        if ((uVar15 + 1 & 1) != 0) goto LAB_140013415;
      }
      lVar17 = (ulonglong)*(uint *)((longlong)&local_4064 + lVar24 * 4 + lVar1 + 0x80) - lVar17;
      *(int *)((longlong)&local_4064 + lVar24 * 4 + lVar1 + 0x80) = (int)lVar17;
      *(int *)(param_1 + lVar24 * 4) = (int)uVar11;
      if (lVar17 < 0) {
        *(int *)(param_1 + lVar24 * 4) = (int)uVar11 + -1;
        if (uVar15 == 0) {
          uVar11 = 0;
          uVar19 = 0;
LAB_1400132aa:
          uVar11 = (ulonglong)auStack_206c[uVar19 + 3] + (ulonglong)*(uint *)(lVar21 + uVar19 * 4) +
                   uVar11;
          *(int *)(lVar21 + uVar19 * 4) = (int)uVar11;
          uVar11 = uVar11 >> 0x20;
        }
        else {
          uVar11 = 0;
          uVar19 = 0;
          do {
            uVar13 = *(uint *)(lVar25 + uVar19 * 4);
            uVar11 = (ulonglong)auStack_206c[uVar19 + 3] +
                     *(uint *)(lVar25 + uVar19 * 4 + -4) + uVar11;
            *(int *)(lVar25 + uVar19 * 4 + -4) = (int)uVar11;
            uVar11 = (ulonglong)auStack_206c[uVar19 + 4] + (ulonglong)uVar13 + (uVar11 >> 0x20);
            *(int *)(lVar25 + uVar19 * 4) = (int)uVar11;
            uVar11 = uVar11 >> 0x20;
            uVar19 = uVar19 + 2;
          } while (uVar23 != uVar19);
          if ((uVar15 + 1 & 1) != 0) goto LAB_1400132aa;
        }
        piVar2 = (int *)((longlong)&local_4064 + lVar24 * 4 + lVar1 + 0x80);
        *piVar2 = *piVar2 + (int)uVar11;
      }
      lVar25 = lVar25 + -4;
      bVar26 = lVar24 != 0;
      lVar24 = lVar24 + -1;
    } while (bVar26);
  }
LAB_140012fb5:
  uVar8 = uVar8 ^ uVar12;
  uVar19 = (ulonglong)uVar8;
  if ((int)uVar8 < 0) {
    if (uVar10 == 0) {
      bVar26 = true;
      uVar19 = 0;
    }
    else {
      bVar26 = true;
      uVar19 = 0;
      do {
        uVar12 = *(uint *)(param_1 + uVar19 * 4);
        uVar8 = *(uint *)(param_1 + uVar19 * 4 + 4);
        *(uint *)(param_1 + uVar19 * 4) = (uint)bVar26 + ~uVar12;
        uVar12 = (uint)CARRY4((uint)bVar26,~uVar12);
        bVar26 = CARRY4(~uVar8,uVar12);
        *(uint *)(param_1 + uVar19 * 4 + 4) = ~uVar8 + uVar12;
        uVar19 = uVar19 + 2;
      } while ((uVar16 & 0x1ffe) != uVar19);
      if ((uVar5 & 1) == 0) goto LAB_14001308a;
    }
    *(uint *)(param_1 + uVar19 * 4) = (uint)bVar26 + ~*(uint *)(param_1 + uVar19 * 4);
  }
LAB_14001308a:
  return (char)uVar19;
}

