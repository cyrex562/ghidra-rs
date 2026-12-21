
void FUN_180004cb0(undefined8 *param_1,int *param_2,int *param_3)

{
  int *piVar1;
  uint uVar2;
  short sVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  undefined8 *puVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  byte bVar13;
  byte bVar14;
  ushort uVar15;
  uint uVar16;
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
  
  aiStack_48[0] = -0x7fffb33a;
  aiStack_48[1] = 1;
  uVar7 = FUN_180003a60();
  lVar4 = -uVar7;
  uVar7 = *(ulonglong *)((longlong)aiStack_48 + lVar4 + 0x4090);
  if (uVar7 == 0) {
    uVar16 = 1;
  }
  else {
    uVar15 = (short)(((int)uVar7 + 7U & 0x1fff8) >> 3) - 1;
    sVar3 = 0xf;
    if (uVar15 != 0) {
      for (; uVar15 >> sVar3 == 0; sVar3 = sVar3 + -1) {
      }
    }
    uVar20 = 1 << (0x10 - ((byte)sVar3 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar16 = 0x10;
    if (uVar20 < 0x10) {
      uVar16 = uVar20;
    }
  }
  uVar16 = -uVar16 & ((ushort)(((short)((uVar7 & 0xffff) >> 3) + 1) - (ushort)((uVar7 & 7) == 0)) +
                     uVar16) - 1;
  uVar20 = uVar16 & 0xffff;
  uVar7 = (ulonglong)uVar20;
  uVar10 = (ulonglong)(uVar20 >> 2);
  if ((short)uVar16 != 0) {
    uVar16 = (uint)(uVar7 - 4);
    puVar8 = param_1;
    if ((~uVar16 & 0x1c) != 0) {
      uVar22 = (ulonglong)(((uint)(uVar7 - 4 >> 2) & 0x3fffffff) + 1 & 7);
      do {
        *(undefined4 *)puVar8 = 0;
        puVar8 = (undefined8 *)((longlong)puVar8 + 4);
        uVar22 = uVar22 - 1;
      } while (uVar22 != 0);
    }
    if (0x1b < uVar16) {
      do {
        *puVar8 = 0;
        puVar8[1] = 0;
        puVar8[2] = 0;
        puVar8[3] = 0;
        puVar8 = puVar8 + 4;
      } while (puVar8 != (undefined8 *)((longlong)param_1 + uVar7));
    }
  }
  uVar22 = uVar10 - 1;
  uVar16 = param_2[uVar10 - 1];
  uVar9 = uVar22;
  if (uVar16 == 0) {
    do {
      if (uVar9 == 0) {
        return;
      }
      uVar16 = param_2[uVar9 - 1];
      uVar9 = uVar9 - 1;
    } while (uVar16 == 0);
  }
  uVar20 = param_3[uVar10 - 1];
  while (uVar20 == 0) {
    lVar17 = uVar22 - 1;
    uVar22 = uVar22 - 1;
    uVar20 = param_3[lVar17];
  }
  lVar17 = uVar9 - uVar22;
  if (uVar9 < uVar22) {
    if (uVar7 == 0) {
      return;
    }
    uVar10 = 0;
    do {
      *(undefined1 *)((longlong)param_1 + uVar10) = *(undefined1 *)((longlong)param_2 + uVar10);
      uVar10 = uVar10 + 1;
    } while (uVar10 < uVar7);
    return;
  }
  uVar21 = 0x1f;
  if (uVar20 != 0) {
    for (; uVar20 >> uVar21 == 0; uVar21 = uVar21 - 1) {
    }
  }
  uVar21 = uVar21 ^ 0x1f;
  bVar13 = (byte)uVar21;
  bVar24 = (char)((' ' - bVar13) * '\x04') >> 2;
  iVar25 = (int)(char)bVar24;
  *(uint *)((longlong)aiStack_48 + lVar4 + 0x401c) = uVar21;
  *(byte *)((longlong)aiStack_48 + lVar4 + 0x4027) = bVar24;
  if (uVar22 != 0) {
    if ((char)bVar24 < '\0') {
      uVar10 = uVar22 & 3;
      uVar7 = uVar22;
      if (uVar10 != 0) {
        do {
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0xc) =
               param_3[uVar7] << (bVar13 & 0x1f);
          uVar7 = uVar7 - 1;
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
      if (3 < uVar22) {
        do {
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0xc) =
               param_3[uVar7] << (bVar13 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 8) =
               param_3[uVar7 - 1] << (bVar13 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 4) =
               param_3[uVar7 - 2] << (bVar13 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4) = param_3[uVar7 - 3] << (bVar13 & 0x1f)
          ;
          uVar7 = uVar7 - 4;
        } while (uVar7 != 0);
      }
    }
    else {
      *(int *)((longlong)aiStack_48 + lVar4 + 0x4020) = iVar25;
      uVar20 = param_3[uVar22];
      uVar7 = uVar22;
      if ((uVar22 & 1) != 0) {
        uVar21 = uVar20 << (bVar13 & 0x1f);
        uVar20 = param_3[uVar22 - 1];
        *(uint *)((longlong)aiStack_48 + uVar22 * 4 + lVar4 + 0xc) =
             uVar20 >> (*(byte *)((longlong)aiStack_48 + lVar4 + 0x4027) & 0x1f) | uVar21;
        uVar7 = uVar22 - 1;
      }
      if (uVar22 != 1) {
        uVar21 = *(uint *)((longlong)aiStack_48 + lVar4 + 0x401c);
        bVar24 = *(byte *)((longlong)aiStack_48 + lVar4 + 0x4027);
        do {
          uVar2 = param_3[uVar7 - 1];
          *(uint *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0xc) =
               uVar2 >> (bVar24 & 0x1f) | uVar20 << ((byte)uVar21 & 0x1f);
          uVar20 = param_3[uVar7 - 2];
          *(uint *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 8) =
               uVar20 >> (bVar24 & 0x1f) | uVar2 << ((byte)uVar21 & 0x1f);
          uVar7 = uVar7 - 2;
        } while (uVar7 != 0);
        iVar25 = *(int *)((longlong)aiStack_48 + lVar4 + 0x4020);
        goto LAB_180004fc9;
      }
      uVar21 = *(uint *)((longlong)aiStack_48 + lVar4 + 0x401c);
      iVar25 = *(int *)((longlong)aiStack_48 + lVar4 + 0x4020);
    }
    bVar24 = *(byte *)((longlong)aiStack_48 + lVar4 + 0x4027);
  }
LAB_180004fc9:
  *(undefined8 **)((longlong)aiStack_48 + lVar4 + 0x4010) = param_1;
  bVar13 = (byte)uVar21;
  bVar14 = (byte)iVar25;
  *(int *)((longlong)aiStack_48 + lVar4 + 0xc) = *param_3 << (bVar13 & 0x1f);
  uVar20 = 0;
  if (-1 < (char)bVar24) {
    uVar20 = uVar16 >> (bVar14 & 0x1f);
  }
  *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x2010) = uVar20;
  if (uVar9 != 0) {
    if (*(char *)((longlong)aiStack_48 + lVar4 + 0x4027) < '\0') {
      uVar10 = uVar9 & 3;
      uVar7 = uVar9;
      if (uVar10 != 0) {
        do {
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0x200c) =
               param_2[uVar7] << (bVar13 & 0x1f);
          uVar7 = uVar7 - 1;
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
      if (3 < uVar9) {
        do {
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0x200c) =
               param_2[uVar7] << (bVar13 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0x2008) =
               param_2[uVar7 - 1] << (bVar13 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0x2004) =
               param_2[uVar7 - 2] << (bVar13 & 0x1f);
          *(int *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0x2000) =
               param_2[uVar7 - 3] << (bVar13 & 0x1f);
          uVar7 = uVar7 - 4;
        } while (uVar7 != 0);
      }
    }
    else {
      uVar7 = uVar9;
      if ((uVar9 & 1) != 0) {
        uVar20 = uVar16 << (bVar13 & 0x1f);
        uVar16 = param_2[uVar9 - 1];
        *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x200c) =
             uVar16 >> (bVar14 & 0x1f) | uVar20;
        uVar7 = uVar9 - 1;
      }
      if (uVar9 != 1) {
        do {
          uVar20 = param_2[uVar7 - 1];
          *(uint *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0x200c) =
               uVar20 >> (bVar14 & 0x1f) | uVar16 << (bVar13 & 0x1f);
          uVar16 = param_2[uVar7 - 2];
          *(uint *)((longlong)aiStack_48 + uVar7 * 4 + lVar4 + 0x2008) =
               uVar16 >> (bVar14 & 0x1f) | uVar20 << (bVar13 & 0x1f);
          uVar7 = uVar7 - 2;
        } while (uVar7 != 0);
      }
    }
  }
  *(int *)((longlong)aiStack_48 + lVar4 + 0x4020) = iVar25;
  *(int *)((longlong)aiStack_48 + lVar4 + 0x200c) = *param_2 << (bVar13 & 0x1f);
  lVar5 = uVar22 * 4 + lVar4;
  uVar10 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar22 * 4 + lVar4 + 0xc);
  uVar7 = uVar22 + 1 & 0xfffffffffffffffe;
  lVar23 = (longlong)aiStack_48 + uVar22 * -4 + uVar9 * 4 + lVar4 + 0x2010;
  do {
    uVar9 = *(ulonglong *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x200c);
    if (uVar9 >> 0x20 == 0) {
      uVar11 = (uVar9 & 0xffffffff) / uVar10;
      uVar9 = (uVar9 & 0xffffffff) % uVar10;
      if (uVar22 != 0) goto LAB_180005210;
LAB_1800051e0:
      do {
        if (uVar11 >> 0x20 == 0) break;
        uVar11 = uVar11 - 1;
        uVar9 = uVar9 + uVar10;
      } while (uVar9 >> 0x20 == 0);
    }
    else {
      uVar11 = uVar9 / uVar10;
      uVar9 = uVar9 % uVar10;
      if (uVar22 == 0) goto LAB_1800051e0;
LAB_180005210:
      do {
        if ((uVar11 >> 0x20 == 0) &&
           (*(uint *)((longlong)aiStack_48 + uVar22 * 4 + lVar4 + 8) * uVar11 <=
            ((ulonglong)*(uint *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2008) |
            uVar9 << 0x20))) break;
        uVar11 = uVar11 - 1;
        uVar9 = uVar9 + uVar10;
      } while (uVar9 >> 0x20 == 0);
    }
    lVar6 = lVar17 * 4 + lVar4 + 0x1fc4;
    lVar19 = 0;
    uVar9 = 0;
    if (uVar22 == 0) {
LAB_1800052d0:
      uVar11 = uVar11 * *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc);
      lVar19 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar6 + 0x48) -
               ((uVar11 & 0xffffffff) + lVar19);
      *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar6 + 0x48) = (int)lVar19;
      lVar19 = (ulonglong)*(uint *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010) -
               ((uVar11 >> 0x20) - (lVar19 >> 0x20));
      *(int *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010) = (int)lVar19;
    }
    else {
      do {
        uVar18 = *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) * uVar11;
        lVar19 = (ulonglong)*(uint *)(lVar23 + -4 + uVar9 * 4) - ((uVar18 & 0xffffffff) + lVar19);
        *(int *)(lVar23 + -4 + uVar9 * 4) = (int)lVar19;
        uVar12 = *(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x10) * uVar11;
        lVar19 = (ulonglong)*(uint *)(lVar23 + uVar9 * 4) -
                 ((uVar12 & 0xffffffff) + ((uVar18 >> 0x20) - (lVar19 >> 0x20)));
        *(int *)(lVar23 + uVar9 * 4) = (int)lVar19;
        lVar19 = (uVar12 >> 0x20) - (lVar19 >> 0x20);
        uVar9 = uVar9 + 2;
      } while (uVar7 != uVar9);
      if ((uVar22 + 1 & 1) != 0) goto LAB_1800052d0;
      lVar19 = (ulonglong)*(uint *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010) - lVar19;
      *(int *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010) = (int)lVar19;
    }
    if (lVar19 < 0) {
      uVar11 = 0;
      uVar9 = 0;
      if (uVar22 == 0) {
LAB_180005180:
        uVar11 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) +
                 (ulonglong)*(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar6 + 0x48) + uVar11;
        *(int *)((longlong)aiStack_48 + uVar9 * 4 + lVar6 + 0x48) = (int)uVar11;
        uVar11 = uVar11 >> 0x20;
      }
      else {
        do {
          uVar11 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0xc) +
                   *(uint *)(lVar23 + -4 + uVar9 * 4) + uVar11;
          *(int *)(lVar23 + -4 + uVar9 * 4) = (int)uVar11;
          uVar11 = (ulonglong)*(uint *)((longlong)aiStack_48 + uVar9 * 4 + lVar4 + 0x10) +
                   (ulonglong)*(uint *)(lVar23 + uVar9 * 4) + (uVar11 >> 0x20);
          *(int *)(lVar23 + uVar9 * 4) = (int)uVar11;
          uVar11 = uVar11 >> 0x20;
          uVar9 = uVar9 + 2;
        } while (uVar7 != uVar9);
        if ((uVar22 + 1 & 1) != 0) goto LAB_180005180;
      }
      piVar1 = (int *)((longlong)aiStack_48 + lVar17 * 4 + lVar5 + 0x2010);
      *piVar1 = *piVar1 + (int)uVar11;
    }
    lVar23 = lVar23 + -4;
    bVar26 = lVar17 != 0;
    lVar17 = lVar17 + -1;
  } while (bVar26);
  if (*(char *)((longlong)aiStack_48 + lVar4 + 0x4027) < '\0') {
    uVar7 = (ulonglong)((uint)(uVar22 + 1) & 3);
    lVar17 = *(longlong *)((longlong)aiStack_48 + lVar4 + 0x4010);
    bVar24 = (byte)*(undefined4 *)((longlong)aiStack_48 + lVar4 + 0x401c);
    if (uVar22 < 3) {
      uVar10 = 0;
    }
    else {
      uVar10 = 0;
      do {
        *(uint *)(lVar17 + uVar10 * 4) =
             *(uint *)((longlong)aiStack_48 + uVar10 * 4 + lVar4 + 0x200c) >> (bVar24 & 0x1f);
        *(uint *)(lVar17 + 4 + uVar10 * 4) =
             *(uint *)((longlong)aiStack_48 + uVar10 * 4 + lVar4 + 0x2010) >> (bVar24 & 0x1f);
        *(uint *)(lVar17 + 8 + uVar10 * 4) =
             *(uint *)((longlong)aiStack_48 + uVar10 * 4 + lVar4 + 0x2014) >> (bVar24 & 0x1f);
        *(uint *)(lVar17 + 0xc + uVar10 * 4) =
             *(uint *)((longlong)aiStack_48 + uVar10 * 4 + lVar4 + 0x2018) >> (bVar24 & 0x1f);
        uVar10 = uVar10 + 4;
      } while ((uVar22 + 1 & 0xfffffffffffffffc) != uVar10);
      if (uVar7 == 0) goto LAB_1800054d6;
    }
    uVar9 = 0;
    do {
      *(uint *)(lVar17 + uVar10 * 4 + uVar9 * 4) =
           *(uint *)((longlong)aiStack_48 + uVar9 * 4 + uVar10 * 4 + lVar4 + 0x200c) >>
           (bVar24 & 0x1f);
      uVar9 = uVar9 + 1;
    } while (uVar7 != uVar9);
  }
  else {
    uVar16 = *(uint *)((longlong)aiStack_48 + lVar4 + 0x200c);
    lVar17 = *(longlong *)((longlong)aiStack_48 + lVar4 + 0x4010);
    bVar24 = (byte)*(undefined4 *)((longlong)aiStack_48 + lVar4 + 0x401c);
    if (uVar22 == 0) {
      uVar10 = 0;
      bVar13 = (byte)*(undefined4 *)((longlong)aiStack_48 + lVar4 + 0x4020);
    }
    else {
      uVar10 = 0;
      bVar13 = (byte)*(undefined4 *)((longlong)aiStack_48 + lVar4 + 0x4020);
      do {
        uVar20 = *(uint *)((longlong)aiStack_48 + uVar10 * 4 + lVar4 + 0x2010);
        *(uint *)(lVar17 + uVar10 * 4) = uVar20 << (bVar13 & 0x1f) | uVar16 >> (bVar24 & 0x1f);
        uVar16 = *(uint *)((longlong)aiStack_48 + uVar10 * 4 + lVar4 + 0x2014);
        *(uint *)(lVar17 + 4 + uVar10 * 4) = uVar16 << (bVar13 & 0x1f) | uVar20 >> (bVar24 & 0x1f);
        uVar10 = uVar10 + 2;
      } while (uVar7 != uVar10);
      if ((uVar22 + 1 & 1) == 0) goto LAB_1800054d6;
    }
    *(uint *)(lVar17 + uVar10 * 4) =
         *(int *)((longlong)aiStack_48 + uVar10 * 4 + lVar4 + 0x2010) << (bVar13 & 0x1f) |
         uVar16 >> (bVar24 & 0x1f);
  }
LAB_1800054d6:
  *(uint *)(lVar17 + uVar22 * 4) =
       *(uint *)((longlong)aiStack_48 + uVar22 * 4 + lVar4 + 0x200c) >> (bVar24 & 0x1f);
  return;
}

