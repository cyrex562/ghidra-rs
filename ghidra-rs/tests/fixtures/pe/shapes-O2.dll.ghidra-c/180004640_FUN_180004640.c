
void FUN_180004640(undefined8 *param_1,int *param_2,int *param_3,ulonglong param_4)

{
  int *piVar1;
  short sVar2;
  int iVar3;
  longlong lVar4;
  longlong lVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  longlong lVar12;
  byte bVar13;
  longlong lVar14;
  undefined8 *puVar15;
  uint uVar16;
  longlong lVar17;
  byte bVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  uint uVar22;
  ulonglong uVar23;
  longlong lVar24;
  bool bVar25;
  ulonglong auStack_444 [127];
  int aiStack_48 [2];
  
  aiStack_48[0] = -0x7fffb9aa;
  aiStack_48[1] = 1;
  uVar9 = FUN_180003a60();
  lVar4 = -uVar9;
  if (param_4 == 0) {
    uVar8 = 1;
  }
  else {
    uVar7 = (short)(((int)param_4 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar16 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar8 = 0x10;
    if (uVar16 < 0x10) {
      uVar8 = uVar16;
    }
  }
  uVar8 = -uVar8 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0))
                   + uVar8) - 1;
  uVar16 = uVar8 & 0xffff;
  uVar9 = (ulonglong)(uVar16 >> 2);
  if ((short)uVar8 != 0) {
    uVar19 = (ulonglong)uVar16 - 4;
    uVar8 = (uint)uVar19;
    puVar15 = param_1;
    if ((~uVar8 & 0x1c) != 0) {
      uVar19 = (ulonglong)(((uint)(uVar19 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        *(undefined4 *)puVar15 = 0;
        puVar15 = (undefined8 *)((longlong)puVar15 + 4);
        uVar19 = uVar19 - 1;
      } while (uVar19 != 0);
    }
    if (0x1b < uVar8) {
      do {
        *puVar15 = 0;
        puVar15[1] = 0;
        puVar15[2] = 0;
        puVar15[3] = 0;
        puVar15 = puVar15 + 4;
      } while (puVar15 != (undefined8 *)((ulonglong)uVar16 + (longlong)param_1));
    }
  }
  uVar19 = uVar9 - 1;
  uVar8 = param_2[uVar9 - 1];
  uVar11 = uVar19;
  if (uVar8 == 0) {
    do {
      if (uVar11 == 0) {
        return;
      }
      uVar8 = param_2[uVar11 - 1];
      uVar11 = uVar11 - 1;
    } while (uVar8 == 0);
  }
  uVar16 = param_3[uVar9 - 1];
  while (uVar16 == 0) {
    lVar14 = uVar19 - 1;
    uVar19 = uVar19 - 1;
    uVar16 = param_3[lVar14];
  }
  lVar14 = uVar11 - uVar19;
  if (uVar19 <= uVar11) {
    iVar3 = 0x1f;
    if (uVar16 != 0) {
      for (; uVar16 >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar6 = (byte)iVar3 ^ 0x1f;
    bVar18 = (char)((' ' - bVar6) * '\x04') >> 2;
    bVar13 = bVar18;
    if (uVar19 != 0) {
      if ((char)bVar18 < '\0') {
        uVar20 = uVar19 & 3;
        uVar9 = uVar19;
        if (uVar20 != 0) {
          do {
            *(int *)((longlong)auStack_444 + uVar9 * 4 + lVar4 + 0x240c) =
                 param_3[uVar9] << (bVar6 & 0x1f);
            uVar9 = uVar9 - 1;
            uVar20 = uVar20 - 1;
          } while (uVar20 != 0);
        }
        if (3 < uVar19) {
          do {
            *(int *)((longlong)auStack_444 + uVar9 * 4 + lVar4 + 0x240c) =
                 param_3[uVar9] << (bVar6 & 0x1f);
            *(int *)((longlong)auStack_444 + uVar9 * 4 + lVar4 + 0x2408) =
                 param_3[uVar9 - 1] << (bVar6 & 0x1f);
            *(int *)((longlong)auStack_444 + uVar9 * 4 + lVar4 + 0x2404) =
                 param_3[uVar9 - 2] << (bVar6 & 0x1f);
            *(int *)((longlong)auStack_444 + uVar9 * 4 + lVar4 + 0x2400) =
                 param_3[uVar9 - 3] << (bVar6 & 0x1f);
            uVar9 = uVar9 - 4;
          } while (uVar9 != 0);
        }
      }
      else {
        uVar16 = param_3[uVar19];
        uVar9 = uVar19;
        if ((uVar19 & 1) != 0) {
          uVar22 = uVar16 << (bVar6 & 0x1f);
          uVar16 = param_3[uVar19 - 1];
          *(undefined8 **)((longlong)auStack_444 + lVar4 + 0x440c) = param_1;
          *(uint *)((longlong)auStack_444 + uVar19 * 4 + lVar4 + 0x240c) =
               uVar16 >> (bVar18 & 0x1f) | uVar22;
          param_1 = *(undefined8 **)((longlong)auStack_444 + lVar4 + 0x440c);
          uVar9 = uVar19 - 1;
        }
        if (uVar19 != 1) {
          *(int *)((longlong)auStack_444 + lVar4 + 0x440c) = (int)(char)bVar18;
          do {
            uVar22 = param_3[uVar9 - 1];
            *(uint *)((longlong)auStack_444 + uVar9 * 4 + lVar4 + 0x240c) =
                 uVar22 >> (bVar18 & 0x1f) | uVar16 << (bVar6 & 0x1f);
            uVar16 = param_3[uVar9 - 2];
            *(uint *)((longlong)auStack_444 + uVar9 * 4 + lVar4 + 0x2408) =
                 uVar16 >> (bVar18 & 0x1f) | uVar22 << (bVar6 & 0x1f);
            uVar9 = uVar9 - 2;
          } while (uVar9 != 0);
          bVar13 = (byte)*(undefined4 *)((longlong)auStack_444 + lVar4 + 0x440c);
        }
      }
    }
    *(int *)((longlong)auStack_444 + lVar4 + 0x240c) = *param_3 << (bVar6 & 0x1f);
    uVar16 = 0;
    if (-1 < (char)bVar18) {
      uVar16 = uVar8 >> (bVar13 & 0x1f);
    }
    *(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0x10) = uVar16;
    if (uVar11 != 0) {
      if ((char)bVar18 < '\0') {
        uVar20 = uVar11 & 3;
        uVar9 = uVar11;
        if (uVar20 != 0) {
          do {
            *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) =
                 param_2[uVar9] << (bVar6 & 0x1f);
            uVar9 = uVar9 - 1;
            uVar20 = uVar20 - 1;
          } while (uVar20 != 0);
        }
        if (3 < uVar11) {
          do {
            *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) =
                 param_2[uVar9] << (bVar6 & 0x1f);
            *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 8) =
                 param_2[uVar9 - 1] << (bVar6 & 0x1f);
            *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 4) =
                 param_2[uVar9 - 2] << (bVar6 & 0x1f);
            *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4) =
                 param_2[uVar9 - 3] << (bVar6 & 0x1f);
            uVar9 = uVar9 - 4;
          } while (uVar9 != 0);
        }
      }
      else {
        uVar9 = uVar11;
        if ((uVar11 & 1) != 0) {
          uVar16 = uVar8 << (bVar6 & 0x1f);
          uVar8 = param_2[uVar11 - 1];
          *(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0xc) =
               uVar8 >> (bVar13 & 0x1f) | uVar16;
          uVar9 = uVar11 - 1;
        }
        if (uVar11 != 1) {
          do {
            uVar16 = param_2[uVar9 - 1];
            *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) =
                 uVar16 >> (bVar13 & 0x1f) | uVar8 << (bVar6 & 0x1f);
            uVar8 = param_2[uVar9 - 2];
            *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 8) =
                 uVar8 >> (bVar13 & 0x1f) | uVar16 << (bVar6 & 0x1f);
            uVar9 = uVar9 - 2;
          } while (uVar9 != 0);
        }
      }
    }
    *(int *)((longlong)aiStack_48 + lVar4 + 0xc) = *param_2 << (bVar6 & 0x1f);
    lVar5 = uVar19 * 4 + lVar4;
    uVar9 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar19 * 4 + lVar4 + 0x240c);
    uVar20 = uVar19 + 1 & 0xfffffffffffffffe;
    lVar12 = (longlong)aiStack_48 + uVar19 * -4 + uVar11 * 4 + lVar4 + 0x10;
    do {
      uVar11 = *(ulonglong *)((longlong)aiStack_48 + lVar14 * 4 + lVar5 + 0xc);
      if (uVar11 >> 0x20 == 0) {
        uVar10 = (uVar11 & 0xffffffff) / uVar9;
        uVar11 = (uVar11 & 0xffffffff) % uVar9;
        if (uVar19 != 0) goto LAB_180004b20;
LAB_180004af0:
        do {
          if (uVar10 >> 0x20 == 0) break;
          uVar10 = uVar10 - 1;
          uVar11 = uVar11 + uVar9;
        } while (uVar11 >> 0x20 == 0);
      }
      else {
        uVar10 = uVar11 / uVar9;
        uVar11 = uVar11 % uVar9;
        if (uVar19 == 0) goto LAB_180004af0;
LAB_180004b20:
        do {
          if ((uVar10 >> 0x20 == 0) &&
             (*(uint *)((longlong)auStack_444 + uVar19 * 4 + lVar4 + 0x2408) * uVar10 <=
              ((ulonglong)*(uint *)((longlong)aiStack_48 + lVar14 * 4 + lVar5 + 8) | uVar11 << 0x20)
             )) break;
          uVar10 = uVar10 - 1;
          uVar11 = uVar11 + uVar9;
        } while (uVar11 >> 0x20 == 0);
      }
      lVar17 = (longlong)aiStack_48 + lVar14 * 4 + lVar4 + 0xc;
      if (uVar19 == 0) {
        lVar24 = 0;
        uVar11 = 0;
LAB_180004be6:
        uVar21 = *(uint *)((longlong)auStack_444 + uVar11 * 4 + lVar4 + 0x240c) * uVar10;
        lVar24 = (ulonglong)*(uint *)(lVar17 + uVar11 * 4) - ((uVar21 & 0xffffffff) + lVar24);
        *(int *)(lVar17 + uVar11 * 4) = (int)lVar24;
        lVar24 = (uVar21 >> 0x20) - (lVar24 >> 0x20);
      }
      else {
        lVar24 = 0;
        uVar11 = 0;
        do {
          uVar21 = *(uint *)((longlong)auStack_444 + uVar11 * 4 + lVar4 + 0x240c) * uVar10;
          lVar17 = (ulonglong)*(uint *)(lVar12 + -4 + uVar11 * 4) - ((uVar21 & 0xffffffff) + lVar24)
          ;
          *(int *)(lVar12 + -4 + uVar11 * 4) = (int)lVar17;
          uVar23 = *(uint *)((longlong)auStack_444 + uVar11 * 4 + lVar4 + 0x2410) * uVar10;
          lVar17 = (ulonglong)*(uint *)(lVar12 + uVar11 * 4) -
                   ((uVar23 & 0xffffffff) + ((uVar21 >> 0x20) - (lVar17 >> 0x20)));
          *(int *)(lVar12 + uVar11 * 4) = (int)lVar17;
          lVar24 = (uVar23 >> 0x20) - (lVar17 >> 0x20);
          uVar11 = uVar11 + 2;
        } while (uVar20 != uVar11);
        lVar17 = (longlong)aiStack_48 + lVar14 * 4 + lVar4 + 0xc;
        if ((uVar19 + 1 & 1) != 0) goto LAB_180004be6;
      }
      lVar24 = (ulonglong)*(uint *)((longlong)aiStack_48 + lVar14 * 4 + lVar5 + 0x10) - lVar24;
      *(int *)((longlong)aiStack_48 + lVar14 * 4 + lVar5 + 0x10) = (int)lVar24;
      *(int *)((longlong)param_1 + lVar14 * 4) = (int)uVar10;
      if (lVar24 < 0) {
        *(int *)((longlong)param_1 + lVar14 * 4) = (int)uVar10 + -1;
        if (uVar19 == 0) {
          uVar10 = 0;
          uVar11 = 0;
LAB_180004a92:
          uVar10 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar11 * 4 + lVar4 + 0x240c) +
                   (ulonglong)*(uint *)(lVar17 + uVar11 * 4) + uVar10;
          *(int *)(lVar17 + uVar11 * 4) = (int)uVar10;
          uVar10 = uVar10 >> 0x20;
        }
        else {
          uVar10 = 0;
          uVar11 = 0;
          do {
            uVar10 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar11 * 4 + lVar4 + 0x240c) +
                     *(uint *)(lVar12 + -4 + uVar11 * 4) + uVar10;
            *(int *)(lVar12 + -4 + uVar11 * 4) = (int)uVar10;
            uVar10 = (ulonglong)*(uint *)((longlong)auStack_444 + uVar11 * 4 + lVar4 + 0x2410) +
                     (ulonglong)*(uint *)(lVar12 + uVar11 * 4) + (uVar10 >> 0x20);
            *(int *)(lVar12 + uVar11 * 4) = (int)uVar10;
            uVar10 = uVar10 >> 0x20;
            uVar11 = uVar11 + 2;
          } while (uVar20 != uVar11);
          if ((uVar19 + 1 & 1) != 0) goto LAB_180004a92;
        }
        piVar1 = (int *)((longlong)aiStack_48 + lVar14 * 4 + lVar5 + 0x10);
        *piVar1 = *piVar1 + (int)uVar10;
      }
      lVar12 = lVar12 + -4;
      bVar25 = lVar14 != 0;
      lVar14 = lVar14 + -1;
    } while (bVar25);
  }
  return;
}

