
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */
/* WARNING: Type propagation algorithm not settling */

undefined1 __cdecl __modei4(uchar *param_1,uchar *param_2,uchar *param_3,ulong64 param_4)

{
  int *piVar1;
  int iVar2;
  int iVar3;
  short sVar4;
  ulonglong uVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  byte bVar12;
  uchar *puVar13;
  ulonglong uVar14;
  longlong lVar15;
  longlong lVar16;
  ulonglong uVar17;
  uint uVar18;
  uint uVar19;
  ulonglong uVar20;
  uint uVar21;
  longlong lVar22;
  uint uVar23;
  ulonglong uVar24;
  bool bVar25;
  undefined8 uStack_4070;
  uint auStack_4068 [2047];
  uint local_206c;
  uint uStack_2068;
  uint auStack_2064 [2057];
  
  if (param_4 == 0) {
    uVar18 = 1;
  }
  else {
    uVar7 = (short)(((int)param_4 + 7U & 0x1fff8) >> 3) - 1;
    sVar4 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar4 == 0; sVar4 = sVar4 + -1) {
      }
    }
    uVar8 = 1 << (0x10 - ((byte)sVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar18 = 0x10;
    if (uVar8 < 0x10) {
      uVar18 = uVar8;
    }
  }
  uVar18 = -uVar18 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0)
                              ) + uVar18) - 1;
  uVar11 = (ulonglong)uVar18 & 0xffff;
  uVar5 = uVar11 >> 2;
  iVar2 = *(int *)(param_2 + uVar5 * 4 + -4);
  iVar3 = *(int *)(param_3 + uVar5 * 4 + -4);
  uVar8 = (uint)uVar5;
  if ((iVar2 < 0) && ((short)uVar18 != 0)) {
    if ((int)uVar11 == 4) {
      uVar19 = 1;
      uVar20 = 0;
    }
    else {
      uVar19 = 1;
      uVar20 = 0;
      do {
        uVar23 = *(uint *)(param_2 + uVar20 * 4);
        uVar21 = *(uint *)(param_2 + uVar20 * 4 + 4);
        *(uint *)(param_2 + uVar20 * 4) = uVar19 + ~uVar23;
        uVar23 = (uint)CARRY4(uVar19,~uVar23);
        uVar19 = (uint)CARRY4(~uVar21,uVar23);
        *(uint *)(param_2 + uVar20 * 4 + 4) = ~uVar21 + uVar23;
        uVar20 = uVar20 + 2;
      } while ((uVar8 & 0x1ffe) != uVar20);
      if ((uVar5 & 1) == 0) goto LAB_1400146f9;
    }
    *(uint *)(param_2 + uVar20 * 4) = uVar19 + ~*(uint *)(param_2 + uVar20 * 4);
  }
LAB_1400146f9:
  if (iVar3 < 0 && (uVar18 & 0xffff) != 0) {
    if ((int)uVar11 == 4) {
      bVar25 = true;
      uVar20 = 0;
    }
    else {
      bVar25 = true;
      uVar20 = 0;
      do {
        uVar19 = *(uint *)(param_3 + uVar20 * 4);
        uVar23 = *(uint *)(param_3 + uVar20 * 4 + 4);
        *(uint *)(param_3 + uVar20 * 4) = (uint)bVar25 + ~uVar19;
        uVar19 = (uint)CARRY4((uint)bVar25,~uVar19);
        bVar25 = CARRY4(~uVar23,uVar19);
        *(uint *)(param_3 + uVar20 * 4 + 4) = ~uVar23 + uVar19;
        uVar20 = uVar20 + 2;
      } while ((uVar8 & 0x1ffe) != uVar20);
      if ((uVar5 & 1) == 0) goto LAB_14001477a;
    }
    *(uint *)(param_3 + uVar20 * 4) = (uint)bVar25 + ~*(uint *)(param_3 + uVar20 * 4);
LAB_14001477a:
    uVar19 = (uint)(uVar11 - 4);
    puVar13 = param_1;
    if ((~uVar19 & 0x1c) != 0) {
      uVar20 = (ulonglong)(((uint)(uVar11 - 4 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        puVar13[0] = '\0';
        puVar13[1] = '\0';
        puVar13[2] = '\0';
        puVar13[3] = '\0';
        puVar13 = puVar13 + 4;
        uVar20 = uVar20 - 1;
      } while (uVar20 != 0);
    }
    if (0x1b < uVar19) {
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
      } while (puVar13 != param_1 + uVar11);
    }
  }
  else if ((uVar18 & 0xffff) != 0) goto LAB_14001477a;
  uVar20 = uVar5 - 1;
  uVar19 = *(uint *)(param_2 + uVar5 * 4 + -4);
  uVar14 = uVar20;
  if (uVar19 == 0) {
    do {
      if (uVar14 == 0) goto joined_r0x000140014d78;
      uVar19 = *(uint *)(param_2 + uVar14 * 4 + -4);
      uVar14 = uVar14 - 1;
    } while (uVar19 == 0);
  }
  uVar23 = *(uint *)(param_3 + uVar5 * 4 + -4);
  if (uVar23 == 0) {
    do {
      uVar23 = *(uint *)(param_3 + uVar20 * 4 + -4);
      uVar20 = uVar20 - 1;
    } while (uVar23 == 0);
  }
  lVar22 = uVar14 - uVar20;
  if (uVar14 < uVar20) {
    if ((uVar18 & 0xffff) != 0) {
      uVar20 = 0;
      do {
        param_1[uVar20] = param_2[uVar20];
        uVar20 = uVar20 + 1;
      } while (uVar20 < uVar11);
    }
  }
  else {
    iVar3 = 0x1f;
    if (uVar23 != 0) {
      for (; uVar23 >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar6 = (byte)iVar3 ^ 0x1f;
    bVar12 = (char)((' ' - bVar6) * '\x04') >> 2;
    if (uVar20 != 0) {
      uVar18 = *(uint *)(param_3 + uVar20 * 4);
      uVar11 = uVar20;
      if ((uVar20 & 1) != 0) {
        uVar21 = uVar18 << (bVar6 & 0x1f);
        uVar18 = *(uint *)(param_3 + uVar20 * 4 + -4);
        uVar23 = 0;
        if (-1 < (char)bVar12) {
          uVar23 = uVar18 >> (bVar12 & 0x1f);
        }
        *(uint *)((longlong)&uStack_4070 + (uVar20 + 1) * 4) = uVar23 | uVar21;
        uVar11 = uVar20 - 1;
      }
      if (uVar20 != 1) {
        do {
          uVar23 = *(uint *)(param_3 + uVar11 * 4 + -4);
          uVar21 = uVar23 >> (bVar12 & 0x1f);
          if ((char)bVar12 < '\0') {
            uVar21 = 0;
          }
          *(uint *)((longlong)&uStack_4070 + (uVar11 + 1) * 4) = uVar21 | uVar18 << (bVar6 & 0x1f);
          uVar18 = *(uint *)(param_3 + uVar11 * 4 + -8);
          uVar21 = uVar18 >> (bVar12 & 0x1f);
          if ((char)bVar12 < '\0') {
            uVar21 = 0;
          }
          *(uint *)((longlong)&uStack_4070 + uVar11 * 4) = uVar23 << (bVar6 & 0x1f) | uVar21;
          uVar11 = uVar11 - 2;
        } while (uVar11 != 0);
      }
    }
    uStack_4070._4_4_ = *(int *)param_3 << (bVar6 & 0x1f);
    uVar18 = 0;
    if (-1 < (char)bVar12) {
      uVar18 = uVar19 >> (bVar12 & 0x1f);
    }
    *(uint *)((longlong)auStack_2064 + (uVar14 - 1) * 4) = uVar18;
    if (uVar14 != 0) {
      if ((uVar14 & 1) == 0) {
        uVar11 = uVar14;
      }
      else {
        uVar23 = uVar19 << (bVar6 & 0x1f);
        uVar19 = *(uint *)(param_2 + uVar14 * 4 + -4);
        uVar18 = 0;
        if (-1 < (char)bVar12) {
          uVar18 = uVar19 >> (bVar12 & 0x1f);
        }
        uVar11 = uVar14 - 1;
        *(uint *)((longlong)&uStack_4070 + (uVar14 + 0x801) * 4) = uVar18 | uVar23;
      }
      if (uVar14 != 1) {
        do {
          uVar18 = *(uint *)(param_2 + uVar11 * 4 + -4);
          uVar23 = uVar18 >> (bVar12 & 0x1f);
          if ((char)bVar12 < '\0') {
            uVar23 = 0;
          }
          *(uint *)((longlong)&uStack_4070 + (uVar11 + 0x801) * 4) =
               uVar23 | uVar19 << (bVar6 & 0x1f);
          uVar19 = *(uint *)(param_2 + uVar11 * 4 + -8);
          uVar23 = uVar19 >> (bVar12 & 0x1f);
          if ((char)bVar12 < '\0') {
            uVar23 = 0;
          }
          *(uint *)((longlong)&uStack_4070 + (uVar11 + 0x800) * 4) =
               uVar18 << (bVar6 & 0x1f) | uVar23;
          uVar11 = uVar11 - 2;
        } while (uVar11 != 0);
      }
    }
    local_206c = *(int *)param_2 << (bVar6 & 0x1f);
    uVar24 = (ulonglong)*(uint *)((longlong)&uStack_4070 + (uVar20 + 1) * 4);
    uVar11 = uVar20 + 1 & 0xfffffffffffffffe;
    lVar15 = (longlong)auStack_2064 + (uVar14 + (-1 - uVar20)) * 4;
    do {
      uVar14 = *(ulonglong *)((longlong)&uStack_4070 + (uVar20 + lVar22 + 0x801) * 4);
      if (uVar14 >> 0x20 == 0) {
        uVar9 = (uVar14 & 0xffffffff) / uVar24;
        uVar14 = (uVar14 & 0xffffffff) % uVar24;
        if (uVar20 != 0) goto LAB_140014b20;
LAB_140014af0:
        do {
          if (uVar9 >> 0x20 == 0) break;
          uVar9 = uVar9 - 1;
          uVar14 = uVar14 + uVar24;
        } while (uVar14 >> 0x20 == 0);
      }
      else {
        uVar9 = uVar14 / uVar24;
        uVar14 = uVar14 % uVar24;
        if (uVar20 == 0) goto LAB_140014af0;
LAB_140014b20:
        do {
          if ((uVar9 >> 0x20 == 0) &&
             (*(uint *)((longlong)&uStack_4070 + uVar20 * 4) * uVar9 <=
              ((ulonglong)*(uint *)((longlong)&uStack_4070 + (uVar20 + lVar22 + 0x800) * 4) |
              uVar14 << 0x20))) break;
          uVar9 = uVar9 - 1;
          uVar14 = uVar14 + uVar24;
        } while (uVar14 >> 0x20 == 0);
      }
      lVar16 = 0;
      uVar14 = 0;
      if (uVar20 == 0) {
LAB_140014be0:
        uVar9 = uVar9 * *(uint *)((longlong)&uStack_4070 + (uVar14 + 1) * 4);
        lVar16 = (ulonglong)*(uint *)((longlong)&uStack_4070 + (lVar22 + uVar14 + 0x801) * 4) -
                 ((uVar9 & 0xffffffff) + lVar16);
        *(int *)((longlong)&uStack_4070 + (lVar22 + uVar14 + 0x801) * 4) = (int)lVar16;
        lVar16 = (ulonglong)*(uint *)((longlong)auStack_2064 + (uVar20 + lVar22 + -1) * 4) -
                 ((uVar9 >> 0x20) - (lVar16 >> 0x20));
        *(int *)((longlong)auStack_2064 + (uVar20 + lVar22 + -1) * 4) = (int)lVar16;
      }
      else {
        do {
          uVar17 = *(uint *)((longlong)&uStack_4070 + (uVar14 + 1) * 4) * uVar9;
          uVar18 = *(uint *)(lVar15 + uVar14 * 4);
          lVar16 = (ulonglong)*(uint *)(lVar15 + (uVar14 - 1) * 4) -
                   ((uVar17 & 0xffffffff) + lVar16);
          *(int *)(lVar15 + (uVar14 - 1) * 4) = (int)lVar16;
          uVar10 = *(uint *)((longlong)&uStack_4070 + (uVar14 + 2) * 4) * uVar9;
          lVar16 = (ulonglong)uVar18 -
                   ((uVar10 & 0xffffffff) + ((uVar17 >> 0x20) - (lVar16 >> 0x20)));
          *(int *)(lVar15 + uVar14 * 4) = (int)lVar16;
          lVar16 = (uVar10 >> 0x20) - (lVar16 >> 0x20);
          uVar14 = uVar14 + 2;
        } while (uVar11 != uVar14);
        if ((uVar20 + 1 & 1) != 0) goto LAB_140014be0;
        lVar16 = (ulonglong)*(uint *)((longlong)auStack_2064 + (uVar20 + lVar22 + -1) * 4) - lVar16;
        *(int *)((longlong)auStack_2064 + (uVar20 + lVar22 + -1) * 4) = (int)lVar16;
      }
      if (lVar16 < 0) {
        uVar9 = 0;
        uVar14 = 0;
        if (uVar20 == 0) {
LAB_140014a90:
          uVar9 = (ulonglong)*(uint *)((longlong)&uStack_4070 + (uVar14 + 1) * 4) +
                  (ulonglong)*(uint *)((longlong)&uStack_4070 + (lVar22 + uVar14 + 0x801) * 4) +
                  uVar9;
          *(int *)((longlong)&uStack_4070 + (lVar22 + uVar14 + 0x801) * 4) = (int)uVar9;
          uVar9 = uVar9 >> 0x20;
        }
        else {
          do {
            uVar18 = *(uint *)(lVar15 + uVar14 * 4);
            uVar9 = (ulonglong)*(uint *)((longlong)&uStack_4070 + (uVar14 + 1) * 4) +
                    *(uint *)(lVar15 + (uVar14 - 1) * 4) + uVar9;
            *(int *)(lVar15 + (uVar14 - 1) * 4) = (int)uVar9;
            uVar9 = (ulonglong)*(uint *)((longlong)&uStack_4070 + (uVar14 + 2) * 4) +
                    (ulonglong)uVar18 + (uVar9 >> 0x20);
            *(int *)(lVar15 + uVar14 * 4) = (int)uVar9;
            uVar9 = uVar9 >> 0x20;
            uVar14 = uVar14 + 2;
          } while (uVar11 != uVar14);
          if ((uVar20 + 1 & 1) != 0) goto LAB_140014a90;
        }
        piVar1 = (int *)((longlong)auStack_2064 + (uVar20 + lVar22 + -1) * 4);
        *piVar1 = *piVar1 + (int)uVar9;
      }
      lVar15 = lVar15 + 0xfffffffffffffffc;
      bVar25 = lVar22 != 0;
      lVar22 = lVar22 + -1;
    } while (bVar25);
    uVar14 = 0;
    if (uVar20 == 0) {
LAB_140014d39:
      uVar18 = 0;
      if (-1 < (char)bVar12) {
        uVar18 = *(int *)((longlong)auStack_2064 + (uVar14 - 1) * 4) << (bVar12 & 0x1f);
      }
      *(uint *)(param_1 + uVar14 * 4) = uVar18 | local_206c >> (bVar6 & 0x1f);
    }
    else {
      do {
        uVar18 = *(uint *)((longlong)auStack_2064 + (uVar14 - 1) * 4);
        uVar19 = uVar18 << (bVar12 & 0x1f);
        if ((char)bVar12 < '\0') {
          uVar19 = 0;
        }
        *(uint *)(param_1 + uVar14 * 4) = uVar19 | local_206c >> (bVar6 & 0x1f);
        local_206c = *(uint *)((longlong)auStack_2064 + uVar14 * 4);
        uVar19 = local_206c << (bVar12 & 0x1f);
        if ((char)bVar12 < '\0') {
          uVar19 = 0;
        }
        *(uint *)(param_1 + uVar14 * 4 + 4) = uVar18 >> (bVar6 & 0x1f) | uVar19;
        uVar14 = uVar14 + 2;
      } while (uVar11 != uVar14);
      if ((uVar20 + 1 & 1) != 0) goto LAB_140014d39;
    }
    uVar18 = *(uint *)((longlong)&uStack_4070 + (uVar20 + 0x801) * 4) >> (bVar6 & 0x1f);
    uVar11 = (ulonglong)uVar18;
    *(uint *)(param_1 + uVar20 * 4) = uVar18;
  }
joined_r0x000140014d78:
  if (iVar2 < 0) {
    if (uVar5 == 1) {
      bVar25 = true;
      uVar11 = 0;
    }
    else {
      bVar25 = true;
      uVar11 = 0;
      do {
        uVar18 = *(uint *)(param_1 + uVar11 * 4);
        uVar19 = *(uint *)(param_1 + uVar11 * 4 + 4);
        *(uint *)(param_1 + uVar11 * 4) = (uint)bVar25 + ~uVar18;
        uVar18 = (uint)CARRY4((uint)bVar25,~uVar18);
        bVar25 = CARRY4(~uVar19,uVar18);
        *(uint *)(param_1 + uVar11 * 4 + 4) = ~uVar19 + uVar18;
        uVar11 = uVar11 + 2;
      } while ((uVar8 & 0x1ffe) != uVar11);
      if ((uVar5 & 1) == 0) goto LAB_140014dd9;
    }
    *(uint *)(param_1 + uVar11 * 4) = (uint)bVar25 + ~*(uint *)(param_1 + uVar11 * 4);
  }
LAB_140014dd9:
  return (char)uVar11;
}

