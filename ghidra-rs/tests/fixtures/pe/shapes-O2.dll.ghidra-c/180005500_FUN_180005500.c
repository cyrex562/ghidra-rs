
void FUN_180005500(undefined8 *param_1,int *param_2,int *param_3)

{
  int *piVar1;
  short sVar2;
  int iVar3;
  longlong lVar4;
  longlong lVar5;
  byte bVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ushort uVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  longlong lVar14;
  byte bVar15;
  uint uVar16;
  undefined8 *puVar17;
  longlong lVar18;
  byte bVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  uint uVar22;
  ulonglong uVar23;
  longlong lVar24;
  bool bVar25;
  int aiStack_4c [3];
  
  aiStack_4c[1] = -0x7fffaaea;
  aiStack_4c[2] = 1;
  uVar7 = FUN_180003a60();
  lVar4 = -uVar7;
  uVar7 = *(ulonglong *)((longlong)aiStack_4c + lVar4 + 0x407c);
  if (uVar7 == 0) {
    uVar10 = 1;
  }
  else {
    uVar9 = (short)(((int)uVar7 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar9 != 0) {
      for (; uVar9 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar16 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar10 = 0x10;
    if (uVar16 < 0x10) {
      uVar10 = uVar16;
    }
  }
  uVar10 = -uVar10 & ((ushort)(((short)((uVar7 & 0xffff) >> 3) + 1) - (ushort)((uVar7 & 7) == 0)) +
                     uVar10) - 1;
  uVar16 = uVar10 & 0xffff;
  uVar7 = (ulonglong)(uVar16 >> 2);
  if ((short)uVar10 != 0) {
    uVar13 = (ulonglong)uVar16 - 4;
    uVar10 = (uint)uVar13;
    puVar17 = param_1;
    if ((~uVar10 & 0x1c) != 0) {
      uVar13 = (ulonglong)(((uint)(uVar13 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        *(undefined4 *)puVar17 = 0;
        puVar17 = (undefined8 *)((longlong)puVar17 + 4);
        uVar13 = uVar13 - 1;
      } while (uVar13 != 0);
    }
    if (0x1b < uVar10) {
      do {
        *puVar17 = 0;
        puVar17[1] = 0;
        puVar17[2] = 0;
        puVar17[3] = 0;
        puVar17 = puVar17 + 4;
      } while (puVar17 != (undefined8 *)((ulonglong)uVar16 + (longlong)param_1));
    }
  }
  uVar13 = uVar7 - 1;
  uVar10 = param_2[uVar7 - 1];
  uVar11 = uVar13;
  if (uVar10 == 0) {
    do {
      if (uVar11 == 0) {
        return;
      }
      uVar10 = param_2[uVar11 - 1];
      uVar11 = uVar11 - 1;
    } while (uVar10 == 0);
  }
  uVar16 = param_3[uVar7 - 1];
  while (uVar16 == 0) {
    lVar14 = uVar13 - 1;
    uVar13 = uVar13 - 1;
    uVar16 = param_3[lVar14];
  }
  lVar14 = uVar11 - uVar13;
  if (uVar11 < uVar13) {
    return;
  }
  iVar3 = 0x1f;
  if (uVar16 != 0) {
    for (; uVar16 >> iVar3 == 0; iVar3 = iVar3 + -1) {
    }
  }
  bVar6 = (byte)iVar3 ^ 0x1f;
  bVar19 = (char)((' ' - bVar6) * '\x04') >> 2;
  bVar15 = bVar19;
  if (uVar13 != 0) {
    *(int *)((longlong)aiStack_4c + lVar4 + 0x4010) = (int)(char)bVar19;
    if ((char)bVar19 < '\0') {
      uVar20 = uVar13 & 3;
      uVar7 = uVar13;
      if (uVar20 != 0) {
        do {
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0x2010) =
               param_3[uVar7] << (bVar6 & 0x1f);
          uVar7 = uVar7 - 1;
          uVar20 = uVar20 - 1;
        } while (uVar20 != 0);
      }
      if (3 < uVar13) {
        do {
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0x2010) =
               param_3[uVar7] << (bVar6 & 0x1f);
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0x200c) =
               param_3[uVar7 - 1] << (bVar6 & 0x1f);
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0x2008) =
               param_3[uVar7 - 2] << (bVar6 & 0x1f);
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0x2004) =
               param_3[uVar7 - 3] << (bVar6 & 0x1f);
          uVar7 = uVar7 - 4;
        } while (uVar7 != 0);
      }
    }
    else {
      uVar16 = param_3[uVar13];
      uVar7 = uVar13;
      if ((uVar13 & 1) != 0) {
        uVar22 = uVar16 << (bVar6 & 0x1f);
        uVar16 = param_3[uVar13 - 1];
        *(uint *)((longlong)aiStack_4c + uVar13 * 4 + lVar4 + 0x2010) =
             uVar16 >> (bVar19 & 0x1f) | uVar22;
        uVar7 = uVar13 - 1;
        bVar15 = (byte)*(undefined4 *)((longlong)aiStack_4c + lVar4 + 0x4010);
      }
      if (uVar13 == 1) goto LAB_1800057df;
      do {
        uVar22 = param_3[uVar7 - 1];
        *(uint *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0x2010) =
             uVar22 >> (bVar19 & 0x1f) | uVar16 << (bVar6 & 0x1f);
        uVar16 = param_3[uVar7 - 2];
        *(uint *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0x200c) =
             uVar16 >> (bVar19 & 0x1f) | uVar22 << (bVar6 & 0x1f);
        uVar7 = uVar7 - 2;
      } while (uVar7 != 0);
    }
    bVar15 = (byte)*(undefined4 *)((longlong)aiStack_4c + lVar4 + 0x4010);
  }
LAB_1800057df:
  *(int *)((longlong)aiStack_4c + lVar4 + 0x2010) = *param_3 << (bVar6 & 0x1f);
  uVar16 = 0;
  if (-1 < (char)bVar19) {
    uVar16 = uVar10 >> (bVar15 & 0x1f);
  }
  *(uint *)((longlong)aiStack_4c + uVar11 * 4 + lVar4 + 0x10) = uVar16;
  if (uVar11 != 0) {
    if ((char)bVar19 < '\0') {
      uVar20 = uVar11 & 3;
      uVar7 = uVar11;
      if (uVar20 != 0) {
        do {
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0xc) =
               param_2[uVar7] << (bVar6 & 0x1f);
          uVar7 = uVar7 - 1;
          uVar20 = uVar20 - 1;
        } while (uVar20 != 0);
      }
      if (3 < uVar11) {
        do {
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0xc) =
               param_2[uVar7] << (bVar6 & 0x1f);
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 8) =
               param_2[uVar7 - 1] << (bVar6 & 0x1f);
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 4) =
               param_2[uVar7 - 2] << (bVar6 & 0x1f);
          *(int *)((longlong)aiStack_4c + uVar7 * 4 + lVar4) = param_2[uVar7 - 3] << (bVar6 & 0x1f);
          uVar7 = uVar7 - 4;
        } while (uVar7 != 0);
      }
    }
    else {
      uVar7 = uVar11;
      if ((uVar11 & 1) != 0) {
        uVar16 = uVar10 << (bVar6 & 0x1f);
        uVar10 = param_2[uVar11 - 1];
        *(uint *)((longlong)aiStack_4c + uVar11 * 4 + lVar4 + 0xc) =
             uVar10 >> (bVar15 & 0x1f) | uVar16;
        uVar7 = uVar11 - 1;
      }
      if (uVar11 != 1) {
        do {
          uVar16 = param_2[uVar7 - 1];
          *(uint *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 0xc) =
               uVar16 >> (bVar15 & 0x1f) | uVar10 << (bVar6 & 0x1f);
          uVar10 = param_2[uVar7 - 2];
          *(uint *)((longlong)aiStack_4c + uVar7 * 4 + lVar4 + 8) =
               uVar10 >> (bVar15 & 0x1f) | uVar16 << (bVar6 & 0x1f);
          uVar7 = uVar7 - 2;
        } while (uVar7 != 0);
      }
    }
  }
  *(int *)((longlong)aiStack_4c + lVar4 + 0xc) = *param_2 << (bVar6 & 0x1f);
  lVar5 = uVar13 * 4 + lVar4;
  uVar7 = (ulonglong)*(uint *)((longlong)aiStack_4c + uVar13 * 4 + lVar4 + 0x2010);
  uVar20 = uVar13 + 1 & 0xfffffffffffffffe;
  lVar12 = (longlong)aiStack_4c + uVar13 * -4 + uVar11 * 4 + lVar4 + 0x10;
  do {
    uVar11 = *(ulonglong *)((longlong)aiStack_4c + lVar14 * 4 + lVar5 + 0xc);
    if (uVar11 >> 0x20 == 0) {
      uVar8 = (uVar11 & 0xffffffff) / uVar7;
      uVar11 = (uVar11 & 0xffffffff) % uVar7;
      if (uVar13 != 0) goto LAB_1800059f0;
LAB_1800059c0:
      do {
        if (uVar8 >> 0x20 == 0) break;
        uVar8 = uVar8 - 1;
        uVar11 = uVar11 + uVar7;
      } while (uVar11 >> 0x20 == 0);
    }
    else {
      uVar8 = uVar11 / uVar7;
      uVar11 = uVar11 % uVar7;
      if (uVar13 == 0) goto LAB_1800059c0;
LAB_1800059f0:
      do {
        if ((uVar8 >> 0x20 == 0) &&
           (*(uint *)((longlong)aiStack_4c + uVar13 * 4 + lVar4 + 0x200c) * uVar8 <=
            ((ulonglong)*(uint *)((longlong)aiStack_4c + lVar14 * 4 + lVar5 + 8) | uVar11 << 0x20)))
        break;
        uVar8 = uVar8 - 1;
        uVar11 = uVar11 + uVar7;
      } while (uVar11 >> 0x20 == 0);
    }
    lVar18 = (longlong)aiStack_4c + lVar14 * 4 + lVar4 + 0xc;
    if (uVar13 == 0) {
      lVar24 = 0;
      uVar11 = 0;
LAB_180005ab6:
      uVar21 = *(uint *)((longlong)aiStack_4c + uVar11 * 4 + lVar4 + 0x2010) * uVar8;
      lVar24 = (ulonglong)*(uint *)(lVar18 + uVar11 * 4) - ((uVar21 & 0xffffffff) + lVar24);
      *(int *)(lVar18 + uVar11 * 4) = (int)lVar24;
      lVar24 = (uVar21 >> 0x20) - (lVar24 >> 0x20);
    }
    else {
      lVar24 = 0;
      uVar11 = 0;
      do {
        uVar21 = *(uint *)((longlong)aiStack_4c + uVar11 * 4 + lVar4 + 0x2010) * uVar8;
        lVar18 = (ulonglong)*(uint *)(lVar12 + -4 + uVar11 * 4) - ((uVar21 & 0xffffffff) + lVar24);
        *(int *)(lVar12 + -4 + uVar11 * 4) = (int)lVar18;
        uVar23 = *(uint *)((longlong)aiStack_4c + uVar11 * 4 + lVar4 + 0x2014) * uVar8;
        lVar18 = (ulonglong)*(uint *)(lVar12 + uVar11 * 4) -
                 ((uVar23 & 0xffffffff) + ((uVar21 >> 0x20) - (lVar18 >> 0x20)));
        *(int *)(lVar12 + uVar11 * 4) = (int)lVar18;
        lVar24 = (uVar23 >> 0x20) - (lVar18 >> 0x20);
        uVar11 = uVar11 + 2;
      } while (uVar20 != uVar11);
      lVar18 = (longlong)aiStack_4c + lVar14 * 4 + lVar4 + 0xc;
      if ((uVar13 + 1 & 1) != 0) goto LAB_180005ab6;
    }
    lVar24 = (ulonglong)*(uint *)((longlong)aiStack_4c + lVar14 * 4 + lVar5 + 0x10) - lVar24;
    *(int *)((longlong)aiStack_4c + lVar14 * 4 + lVar5 + 0x10) = (int)lVar24;
    *(int *)((longlong)param_1 + lVar14 * 4) = (int)uVar8;
    if (lVar24 < 0) {
      *(int *)((longlong)param_1 + lVar14 * 4) = (int)uVar8 + -1;
      if (uVar13 == 0) {
        uVar8 = 0;
        uVar11 = 0;
LAB_180005967:
        uVar8 = (ulonglong)*(uint *)((longlong)aiStack_4c + uVar11 * 4 + lVar4 + 0x2010) +
                (ulonglong)*(uint *)(lVar18 + uVar11 * 4) + uVar8;
        *(int *)(lVar18 + uVar11 * 4) = (int)uVar8;
        uVar8 = uVar8 >> 0x20;
      }
      else {
        uVar8 = 0;
        uVar11 = 0;
        do {
          uVar8 = (ulonglong)*(uint *)((longlong)aiStack_4c + uVar11 * 4 + lVar4 + 0x2010) +
                  *(uint *)(lVar12 + -4 + uVar11 * 4) + uVar8;
          *(int *)(lVar12 + -4 + uVar11 * 4) = (int)uVar8;
          uVar8 = (ulonglong)*(uint *)((longlong)aiStack_4c + uVar11 * 4 + lVar4 + 0x2014) +
                  (ulonglong)*(uint *)(lVar12 + uVar11 * 4) + (uVar8 >> 0x20);
          *(int *)(lVar12 + uVar11 * 4) = (int)uVar8;
          uVar8 = uVar8 >> 0x20;
          uVar11 = uVar11 + 2;
        } while (uVar20 != uVar11);
        if ((uVar13 + 1 & 1) != 0) goto LAB_180005967;
      }
      piVar1 = (int *)((longlong)aiStack_4c + lVar14 * 4 + lVar5 + 0x10);
      *piVar1 = *piVar1 + (int)uVar8;
    }
    lVar12 = lVar12 + -4;
    bVar25 = lVar14 == 0;
    lVar14 = lVar14 + -1;
    if (bVar25) {
      return;
    }
  } while( true );
}

