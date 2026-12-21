
void FUN_180005b80(undefined8 *param_1,int *param_2,int *param_3,ulonglong param_4)

{
  int *piVar1;
  uint uVar2;
  short sVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  ushort uVar7;
  uint uVar8;
  ulonglong uVar9;
  undefined8 *puVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  byte bVar15;
  byte bVar16;
  longlong lVar17;
  ulonglong uVar18;
  longlong lVar19;
  uint uVar20;
  uint uVar21;
  ulonglong uVar22;
  longlong lVar23;
  byte bVar24;
  int iVar25;
  bool bVar26;
  int aiStack_48 [2];
  
  aiStack_48[0] = -0x7fffa46a;
  aiStack_48[1] = 1;
  uVar9 = FUN_180003a60();
  lVar4 = -uVar9;
  if (param_4 == 0) {
    uVar8 = 1;
  }
  else {
    uVar7 = (short)(((int)param_4 + 7U & 0x1fff8) >> 3) - 1;
    sVar3 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar3 == 0; sVar3 = sVar3 + -1) {
      }
    }
    uVar21 = 1 << (0x10 - ((byte)sVar3 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar8 = 0x10;
    if (uVar21 < 0x10) {
      uVar8 = uVar21;
    }
  }
  uVar8 = -uVar8 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0))
                   + uVar8) - 1;
  uVar21 = uVar8 & 0xffff;
  uVar9 = (ulonglong)uVar21;
  uVar12 = (ulonglong)(uVar21 >> 2);
  if ((short)uVar8 != 0) {
    uVar8 = (uint)(uVar9 - 4);
    puVar10 = param_1;
    if ((~uVar8 & 0x1c) != 0) {
      uVar22 = (ulonglong)(((uint)(uVar9 - 4 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        *(undefined4 *)puVar10 = 0;
        puVar10 = (undefined8 *)((longlong)puVar10 + 4);
        uVar22 = uVar22 - 1;
      } while (uVar22 != 0);
    }
    if (0x1b < uVar8) {
      do {
        *puVar10 = 0;
        puVar10[1] = 0;
        puVar10[2] = 0;
        puVar10[3] = 0;
        puVar10 = puVar10 + 4;
      } while (puVar10 != (undefined8 *)((longlong)param_1 + uVar9));
    }
  }
  uVar22 = uVar12 - 1;
  uVar8 = param_2[uVar12 - 1];
  uVar11 = uVar22;
  if (uVar8 == 0) {
    do {
      if (uVar11 == 0) {
        return;
      }
      uVar8 = param_2[uVar11 - 1];
      uVar11 = uVar11 - 1;
    } while (uVar8 == 0);
  }
  uVar21 = param_3[uVar12 - 1];
  while (uVar21 == 0) {
    lVar17 = uVar22 - 1;
    uVar22 = uVar22 - 1;
    uVar21 = param_3[lVar17];
  }
  lVar17 = uVar11 - uVar22;
  if (uVar11 < uVar22) {
    if (uVar9 == 0) {
      return;
    }
    uVar12 = 0;
    do {
      *(undefined1 *)((longlong)param_1 + uVar12) = *(undefined1 *)((longlong)param_2 + uVar12);
      uVar12 = uVar12 + 1;
    } while (uVar12 < uVar9);
    return;
  }
  uVar20 = 0x1f;
  if (uVar21 != 0) {
    for (; uVar21 >> uVar20 == 0; uVar20 = uVar20 - 1) {
    }
  }
  uVar20 = uVar20 ^ 0x1f;
  bVar15 = (byte)uVar20;
  bVar24 = (char)((' ' - bVar15) * '\x04') >> 2;
  iVar25 = (int)(char)bVar24;
  *(uint *)((longlong)aiStack_48 + lVar4 + 0x401c) = uVar20;
  *(byte *)((longlong)aiStack_48 + lVar4 + 0x4027) = bVar24;
  if (uVar22 != 0) {
    if ((char)bVar24 < '\0') {
      uVar12 = uVar22 & 3;
      uVar9 = uVar22;
      if (uVar12 != 0) {
        do {
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) =
               param_3[uVar9] << (bVar15 & 0x1f);
          uVar9 = uVar9 - 1;
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
      }
      if (3 < uVar22) {
        do {
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) =
               param_3[uVar9] << (bVar15 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 8) =
               param_3[uVar9 - 1] << (bVar15 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 4) =
               param_3[uVar9 - 2] << (bVar15 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4) = param_3[uVar9 - 3] << (bVar15 & 0x1f)
          ;
          uVar9 = uVar9 - 4;
        } while (uVar9 != 0);
      }
    }
    else {
      *(int *)((longlong)aiStack_48 + lVar4 + 0x4020) = iVar25;
      uVar21 = param_3[uVar22];
      uVar9 = uVar22;
      if ((uVar22 & 1) != 0) {
        uVar20 = uVar21 << (bVar15 & 0x1f);
        uVar21 = param_3[uVar22 - 1];
        *(uint *)((longlong)aiStack_48 + uVar22 * 4 + lVar4 + 0xc) =
             uVar21 >> (*(byte *)((longlong)aiStack_48 + lVar4 + 0x4027) & 0x1f) | uVar20;
        uVar9 = uVar22 - 1;
      }
      if (uVar22 != 1) {
        uVar20 = *(uint *)((longlong)aiStack_48 + lVar4 + 0x401c);
        bVar24 = *(byte *)((longlong)aiStack_48 + lVar4 + 0x4027);
        do {
          uVar2 = param_3[uVar9 - 1];
          *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) =
               uVar2 >> (bVar24 & 0x1f) | uVar21 << ((byte)uVar20 & 0x1f);
          uVar21 = param_3[uVar9 - 2];
          *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 8) =
               uVar21 >> (bVar24 & 0x1f) | uVar2 << ((byte)uVar20 & 0x1f);
          uVar9 = uVar9 - 2;
        } while (uVar9 != 0);
        iVar25 = *(int *)((longlong)aiStack_48 + lVar4 + 0x4020);
        goto LAB_180005e89;
      }
      uVar20 = *(uint *)((longlong)aiStack_48 + lVar4 + 0x401c);
      iVar25 = *(int *)((longlong)aiStack_48 + lVar4 + 0x4020);
    }
    bVar24 = *(byte *)((longlong)aiStack_48 + lVar4 + 0x4027);
  }
LAB_180005e89:
  *(undefined8 **)((longlong)aiStack_48 + lVar4 + 0x4010) = param_1;
  bVar15 = (byte)uVar20;
  bVar16 = (byte)iVar25;
  *(int *)((longlong)aiStack_48 + lVar4 + 0xc) = *param_3 << (bVar15 & 0x1f);
  uVar21 = 0;
  if (-1 < (char)bVar24) {
    uVar21 = uVar8 >> (bVar16 & 0x1f);
  }
  *(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0x2010) = uVar21;
  if (uVar11 != 0) {
    if (*(char *)((longlong)aiStack_48 + lVar4 + 0x4027) < '\0') {
      uVar12 = uVar11 & 3;
      uVar9 = uVar11;
      if (uVar12 != 0) {
        do {
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x200c) =
               param_2[uVar9] << (bVar15 & 0x1f);
          uVar9 = uVar9 - 1;
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
      }
      if (3 < uVar11) {
        do {
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x200c) =
               param_2[uVar9] << (bVar15 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x2008) =
               param_2[uVar9 - 1] << (bVar15 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x2004) =
               param_2[uVar9 - 2] << (bVar15 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x2000) =
               param_2[uVar9 - 3] << (bVar15 & 0x1f);
          uVar9 = uVar9 - 4;
        } while (uVar9 != 0);
      }
    }
    else {
      uVar9 = uVar11;
      if ((uVar11 & 1) != 0) {
        uVar21 = uVar8 << (bVar15 & 0x1f);
        uVar8 = param_2[uVar11 - 1];
        *(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0x200c) =
             uVar8 >> (bVar16 & 0x1f) | uVar21;
        uVar9 = uVar11 - 1;
      }
      if (uVar11 != 1) {
        do {
          uVar21 = param_2[uVar9 - 1];
          *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x200c) =
               uVar21 >> (bVar16 & 0x1f) | uVar8 << (bVar15 & 0x1f);
          uVar8 = param_2[uVar9 - 2];
          *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x2008) =
               uVar8 >> (bVar16 & 0x1f) | uVar21 << (bVar15 & 0x1f);
          uVar9 = uVar9 - 2;
        } while (uVar9 != 0);
      }
    }
  }
  *(int *)((longlong)aiStack_48 + lVar4 + 0x4020) = iVar25;
  *(int *)((longlong)aiStack_48 + lVar4 + 0x200c) = *param_2 << (bVar15 & 0x1f);
  lVar5 = uVar22 * 4 + lVar4;
  uVar12 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar22 * 4 + lVar4 + 0xc);
  uVar9 = uVar22 + 1 & 0xfffffffffffffffe;
  lVar23 = (longlong)aiStack_48 + uVar22 * -4 + uVar11 * 4 + lVar4 + 0x2010;
  do {
    uVar11 = *(ulonglong *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x200c);
    if (uVar11 >> 0x20 == 0) {
      uVar13 = (uVar11 & 0xffffffff) / uVar12;
      uVar11 = (uVar11 & 0xffffffff) % uVar12;
      if (uVar22 != 0) goto LAB_1800060d0;
LAB_1800060a0:
      do {
        if (uVar13 >> 0x20 == 0) break;
        uVar13 = uVar13 - 1;
        uVar11 = uVar11 + uVar12;
      } while (uVar11 >> 0x20 == 0);
    }
    else {
      uVar13 = uVar11 / uVar12;
      uVar11 = uVar11 % uVar12;
      if (uVar22 == 0) goto LAB_1800060a0;
LAB_1800060d0:
      do {
        if ((uVar13 >> 0x20 == 0) &&
           (*(uint *)((longlong)aiStack_48 + uVar22 * 4 + lVar4 + 8) * uVar13 <=
            ((ulonglong)*(uint *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2008) |
            uVar11 << 0x20))) break;
        uVar13 = uVar13 - 1;
        uVar11 = uVar11 + uVar12;
      } while (uVar11 >> 0x20 == 0);
    }
    lVar6 = lVar17 * 4 + lVar4 + 0x1fc4;
    lVar19 = 0;
    uVar11 = 0;
    if (uVar22 == 0) {
LAB_180006190:
      uVar13 = uVar13 * *(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0xc);
      lVar19 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar6 + 0x48) -
               ((uVar13 & 0xffffffff) + lVar19);
      *(int *)((longlong)aiStack_48 + uVar11 * 4 + lVar6 + 0x48) = (int)lVar19;
      lVar19 = (ulonglong)*(uint *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010) -
               ((uVar13 >> 0x20) - (lVar19 >> 0x20));
      *(int *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010) = (int)lVar19;
    }
    else {
      do {
        uVar18 = *(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0xc) * uVar13;
        lVar19 = (ulonglong)*(uint *)(lVar23 + -4 + uVar11 * 4) - ((uVar18 & 0xffffffff) + lVar19);
        *(int *)(lVar23 + -4 + uVar11 * 4) = (int)lVar19;
        uVar14 = *(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0x10) * uVar13;
        lVar19 = (ulonglong)*(uint *)(lVar23 + uVar11 * 4) -
                 ((uVar14 & 0xffffffff) + ((uVar18 >> 0x20) - (lVar19 >> 0x20)));
        *(int *)(lVar23 + uVar11 * 4) = (int)lVar19;
        lVar19 = (uVar14 >> 0x20) - (lVar19 >> 0x20);
        uVar11 = uVar11 + 2;
      } while (uVar9 != uVar11);
      if ((uVar22 + 1 & 1) != 0) goto LAB_180006190;
      lVar19 = (ulonglong)*(uint *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010) - lVar19;
      *(int *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010) = (int)lVar19;
    }
    if (lVar19 < 0) {
      uVar13 = 0;
      uVar11 = 0;
      if (uVar22 == 0) {
LAB_180006040:
        uVar13 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0xc) +
                 (ulonglong)*(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar6 + 0x48) + uVar13;
        *(int *)((longlong)aiStack_48 + uVar11 * 4 + lVar6 + 0x48) = (int)uVar13;
        uVar13 = uVar13 >> 0x20;
      }
      else {
        do {
          uVar13 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0xc) +
                   *(uint *)(lVar23 + -4 + uVar11 * 4) + uVar13;
          *(int *)(lVar23 + -4 + uVar11 * 4) = (int)uVar13;
          uVar13 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar11 * 4 + lVar4 + 0x10) +
                   (ulonglong)*(uint *)(lVar23 + uVar11 * 4) + (uVar13 >> 0x20);
          *(int *)(lVar23 + uVar11 * 4) = (int)uVar13;
          uVar13 = uVar13 >> 0x20;
          uVar11 = uVar11 + 2;
        } while (uVar9 != uVar11);
        if ((uVar22 + 1 & 1) != 0) goto LAB_180006040;
      }
      piVar1 = (int *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010);
      *piVar1 = *piVar1 + (int)uVar13;
    }
    lVar23 = lVar23 + -4;
    bVar26 = lVar17 != 0;
    lVar17 = lVar17 + -1;
  } while (bVar26);
  if (*(char *)((longlong)aiStack_48 + lVar4 + 0x4027) < '\0') {
    uVar9 = (ulonglong)((uint)(uVar22 + 1) & 3);
    lVar17 = *(longlong *)((longlong)aiStack_48 + lVar4 + 0x4010);
    bVar24 = (byte)*(undefined4 *)((longlong)aiStack_48 + lVar4 + 0x401c);
    if (uVar22 < 3) {
      uVar12 = 0;
    }
    else {
      uVar12 = 0;
      do {
        *(uint *)(lVar17 + uVar12 * 4) =
             *(uint *)((longlong)aiStack_48 + uVar12 * 4 + lVar4 + 0x200c) >> (bVar24 & 0x1f);
        *(uint *)(lVar17 + 4 + uVar12 * 4) =
             *(uint *)((longlong)aiStack_48 + uVar12 * 4 + lVar4 + 0x2010) >> (bVar24 & 0x1f);
        *(uint *)(lVar17 + 8 + uVar12 * 4) =
             *(uint *)((longlong)aiStack_48 + uVar12 * 4 + lVar4 + 0x2014) >> (bVar24 & 0x1f);
        *(uint *)(lVar17 + 0xc + uVar12 * 4) =
             *(uint *)((longlong)aiStack_48 + uVar12 * 4 + lVar4 + 0x2018) >> (bVar24 & 0x1f);
        uVar12 = uVar12 + 4;
      } while ((uVar22 + 1 & 0xfffffffffffffffc) != uVar12);
      if (uVar9 == 0) goto LAB_180006396;
    }
    uVar11 = 0;
    do {
      *(uint *)(lVar17 + uVar12 * 4 + uVar11 * 4) =
           *(uint *)((longlong)aiStack_48 + uVar11 * 4 + uVar12 * 4 + lVar4 + 0x200c) >>
           (bVar24 & 0x1f);
      uVar11 = uVar11 + 1;
    } while (uVar9 != uVar11);
  }
  else {
    uVar8 = *(uint *)((longlong)aiStack_48 + lVar4 + 0x200c);
    lVar17 = *(longlong *)((longlong)aiStack_48 + lVar4 + 0x4010);
    bVar24 = (byte)*(undefined4 *)((longlong)aiStack_48 + lVar4 + 0x401c);
    if (uVar22 == 0) {
      uVar12 = 0;
      bVar15 = (byte)*(undefined4 *)((longlong)aiStack_48 + lVar4 + 0x4020);
    }
    else {
      uVar12 = 0;
      bVar15 = (byte)*(undefined4 *)((longlong)aiStack_48 + lVar4 + 0x4020);
      do {
        uVar21 = *(uint *)((longlong)aiStack_48 + uVar12 * 4 + lVar4 + 0x2010);
        *(uint *)(lVar17 + uVar12 * 4) = uVar21 << (bVar15 & 0x1f) | uVar8 >> (bVar24 & 0x1f);
        uVar8 = *(uint *)((longlong)aiStack_48 + uVar12 * 4 + lVar4 + 0x2014);
        *(uint *)(lVar17 + 4 + uVar12 * 4) = uVar8 << (bVar15 & 0x1f) | uVar21 >> (bVar24 & 0x1f);
        uVar12 = uVar12 + 2;
      } while (uVar9 != uVar12);
      if ((uVar22 + 1 & 1) == 0) goto LAB_180006396;
    }
    *(uint *)(lVar17 + uVar12 * 4) =
         *(int *)((longlong)aiStack_48 + uVar12 * 4 + lVar4 + 0x2010) << (bVar15 & 0x1f) |
         uVar8 >> (bVar24 & 0x1f);
  }
LAB_180006396:
  *(uint *)(lVar17 + uVar22 * 4) =
       *(uint *)((longlong)aiStack_48 + uVar22 * 4 + lVar4 + 0x200c) >> (bVar24 & 0x1f);
  return;
}

