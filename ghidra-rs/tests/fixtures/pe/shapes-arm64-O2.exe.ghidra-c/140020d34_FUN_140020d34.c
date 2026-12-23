
void FUN_140020d34(ulonglong *param_1,ulonglong param_2,ulonglong param_3,uint param_4)

{
  byte *pbVar1;
  int iVar2;
  uint uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  bool bVar7;
  ushort uVar8;
  uint uVar9;
  undefined4 uVar10;
  ulonglong uVar11;
  undefined4 uVar12;
  uint uVar13;
  ulonglong uVar14;
  undefined4 uVar15;
  int iVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  int *piVar19;
  longlong lVar20;
  byte bVar21;
  ulonglong *puVar22;
  ulonglong uVar23;
  undefined8 uVar24;
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  ulonglong local_60;
  ushort local_58;
  ulonglong local_50;
  ushort local_48;
  
  uVar8 = (ushort)param_4;
  uVar9 = 1;
  if ((param_2 != 0) &&
     (uVar13 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar9 = uVar13 & 0x1ffff, (uVar13 & 0x1fff0) != 0)) {
    uVar9 = 0x10;
  }
  uVar13 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar13 = uVar13 + 1;
  }
  uVar9 = (uVar13 + uVar9) - 1 & -uVar9;
  uVar13 = uVar9 >> 2;
  uVar23 = (ulonglong)uVar13 & 0x3fff;
  if (uVar23 < 2) {
    if ((uVar13 & 0x3fff) == 0) {
      return;
    }
    if (uVar23 == 1) {
      uVar9 = (int)(short)uVar8 & 0x7fff;
      if (uVar9 < 0x3fff) {
        *(undefined4 *)param_1 = 0;
        return;
      }
      if (0x401d < uVar9) {
        *(uint *)param_1 = (int)(short)uVar8 >> 0xf ^ 0x7fffffff;
        return;
      }
      uVar9 = 0x3e - (int)(short)uVar8;
      iVar16 = 0;
      if ((uVar9 & 0x40) == 0) {
        iVar16 = (int)(param_3 >> ((ulonglong)(uVar9 & 0x7f) & 0x3f));
      }
      iVar2 = -iVar16;
      if (-1 < (short)uVar8) {
        iVar2 = iVar16;
      }
      *(int *)param_1 = iVar2;
      return;
    }
  }
  else {
    if (uVar23 == 2) {
      uVar9 = (int)(short)uVar8 & 0x7fff;
      if (uVar9 < 0x3fff) {
        *param_1 = 0;
        return;
      }
      if (0x403d < uVar9) {
        *param_1 = ((longlong)(short)uVar8 << 0x20) >> 0x2f ^ 0x7fffffffffffffff;
        return;
      }
      uVar9 = 0x3e - (int)(short)uVar8;
      uVar23 = 0;
      if ((uVar9 & 0x40) == 0) {
        uVar23 = param_3 >> ((ulonglong)(uVar9 & 0x7f) & 0x3f);
      }
      uVar17 = -uVar23;
      if (-1 < (short)uVar8) {
        uVar17 = uVar23;
      }
      *param_1 = uVar17;
      return;
    }
    if (uVar23 == 3) {
      uVar9 = param_4 & 0x7fff;
      if (uVar9 < 0x3fff) {
        uVar17 = 0;
        uVar9 = 0;
        uVar13 = 0;
      }
      else if (uVar9 < 0x407e) {
        if (uVar9 < 0x403e) {
          uVar13 = 0;
          uVar23 = 0;
          if ((0x3e - uVar9 & 0x40) == 0) {
            uVar23 = param_3 >> ((ulonglong)(0x3e - uVar9 & 0x7f) & 0x3f);
          }
        }
        else {
          uVar9 = uVar9 + 0x42;
          uVar17 = param_3 << ((ulonglong)(uVar9 & 0x7f) & 0x3f);
          bVar7 = (uVar9 & 0x40) == 0;
          uVar23 = uVar17;
          if (bVar7) {
            uVar23 = (param_3 >> 1) >> ((ulonglong)~uVar9 & 0x3f);
          }
          uVar13 = (uint)uVar23;
          uVar23 = 0;
          if (bVar7) {
            uVar23 = uVar17;
          }
        }
        uVar17 = uVar23;
        if (0x7fffffff < (uint)(int)(short)uVar8) {
          uVar17 = -uVar23;
          uVar13 = -(uVar13 + (uVar23 != 0));
        }
        uVar9 = (uint)(uVar17 >> 0x20);
      }
      else {
        uVar9 = ~((int)(short)uVar8 >> 0xf);
        uVar17 = (ulonglong)uVar9;
        uVar13 = uVar9;
      }
      *(int *)param_1 = (int)uVar17;
      *(uint *)((longlong)param_1 + 4) = uVar9;
      *(uint *)(param_1 + 1) = uVar13;
      return;
    }
    if (uVar23 == 4) {
      uVar9 = param_4 & 0x7fff;
      if (uVar9 < 0x3fff) {
        uVar10 = 0;
        uVar24 = 0;
        uVar12 = 0;
      }
      else {
        if (uVar9 < 0x407e) {
          if (uVar9 < 0x403e) {
            uVar23 = 0;
            uVar14 = 0;
            if ((0x3e - uVar9 & 0x40) == 0) {
              uVar14 = param_3 >> ((ulonglong)(0x3e - uVar9 & 0x7f) & 0x3f);
            }
          }
          else {
            uVar9 = uVar9 + 0x42;
            uVar17 = param_3 << ((ulonglong)(uVar9 & 0x7f) & 0x3f);
            bVar7 = (uVar9 & 0x40) == 0;
            uVar23 = uVar17;
            if (bVar7) {
              uVar23 = (param_3 >> 1) >> ((ulonglong)~uVar9 & 0x3f);
            }
            uVar14 = 0;
            if (bVar7) {
              uVar14 = uVar17;
            }
          }
          if (0x7fffffff < (uint)(int)(short)uVar8) {
            uVar23 = -(uVar23 + (uVar14 != 0));
            uVar14 = -uVar14;
          }
          uVar15 = (undefined4)(uVar14 >> 0x20);
        }
        else {
          uVar23 = (longlong)((ulonglong)(uint)(int)(short)uVar8 << 0x20) >> 0x2f;
          uVar14 = ~uVar23;
          uVar23 = uVar23 ^ 0x7fffffffffffffff;
          uVar15 = (undefined4)(uVar14 >> 0x20);
          uVar14 = uVar14 & 0xffffffff;
        }
        uVar12 = (undefined4)(uVar23 >> 0x20);
        uVar10 = (undefined4)uVar14;
        uVar24 = CONCAT44((int)uVar23,uVar15);
      }
      *(undefined4 *)param_1 = uVar10;
      *(undefined8 *)((longlong)param_1 + 4) = uVar24;
      *(undefined4 *)((longlong)param_1 + 0xc) = uVar12;
      return;
    }
  }
  uVar17 = (ulonglong)uVar9 & 0xffff;
  local_60 = param_3;
  local_58 = uVar8;
  if ((param_4 & 0x7fff) == 0x7fff) {
    iVar16 = 0;
  }
  else if ((param_4 & 0x7fff) == 0) {
    if (param_3 == 0) {
      iVar16 = 0;
      local_60 = 0;
    }
    else {
      iVar16 = -0x3ffd - (int)LZCOUNT(param_3);
      local_60 = param_3 << (LZCOUNT(param_3) & 0x3fU);
      local_58 = uVar8 & 0x8000 | 0x3ffe;
    }
  }
  else {
    iVar16 = (param_4 & 0x7fff) - 0x3ffe;
    local_58 = uVar8 & 0x8000 | 0x3ffe;
  }
  uVar9 = 0x40;
  if ((longlong)iVar16 == uVar17 * 8) {
    uVar9 = 0x41;
  }
  uVar3 = iVar16 - uVar9;
  uVar13 = uVar3 & ((int)uVar3 >> 0x1f ^ 0xffffffffU);
  if (uVar3 != 0 && (int)uVar9 <= iVar16) {
    FUN_14000a5cc(&local_50,&local_60,uVar9);
    param_4 = (uint)local_48;
    param_3 = local_50;
    uVar8 = local_48;
  }
  uVar9 = param_4 & 0x7fff;
  if (uVar9 < 0x3fff) {
    uVar11 = 0;
    uVar14 = 0;
  }
  else if (uVar9 < 0x407e) {
    if (uVar9 < 0x403e) {
      uVar14 = 0;
      uVar18 = 0;
      if ((0x3e - uVar9 & 0x40) == 0) {
        uVar18 = param_3 >> ((ulonglong)(0x3e - uVar9 & 0x7f) & 0x3f);
      }
    }
    else {
      uVar9 = uVar9 + 0x42;
      uVar11 = param_3 << ((ulonglong)(uVar9 & 0x7f) & 0x3f);
      bVar7 = (uVar9 & 0x40) == 0;
      uVar14 = uVar11;
      if (bVar7) {
        uVar14 = (param_3 >> 1) >> ((ulonglong)~uVar9 & 0x3f);
      }
      uVar18 = 0;
      if (bVar7) {
        uVar18 = uVar11;
      }
    }
    uVar11 = uVar18;
    if (0x7fffffff < (uint)(int)(short)uVar8) {
      uVar11 = -uVar18;
      uVar14 = -(uVar14 + (uVar18 != 0));
    }
  }
  else {
    uVar11 = ~((longlong)((ulonglong)(uint)(int)(short)uVar8 << 0x20) >> 0x2f);
    uVar14 = uVar11;
  }
  uVar18 = (ulonglong)(uVar13 >> 5);
  iVar16 = -((uint)uVar14 & 1);
  if (uVar18 != 0) {
    lVar20 = uVar18 << 2;
    puVar22 = param_1;
    do {
      lVar20 = lVar20 + -4;
      *(undefined4 *)puVar22 = 0;
      puVar22 = (ulonglong *)((longlong)puVar22 + 4);
    } while (lVar20 != 0);
  }
  *(int *)((longlong)param_1 + uVar18 * 4) = iVar16 << (ulonglong)(uVar13 & 0x1f);
  if (uVar23 != uVar18 + 1) {
    lVar20 = uVar23 * 4 + uVar18 * -4 + -4;
    piVar19 = (int *)((longlong)param_1 + (uVar18 + 1) * 4);
    do {
      lVar20 = lVar20 + -4;
      *piVar19 = iVar16;
      piVar19 = piVar19 + 1;
    } while (lVar20 != 0);
  }
  uVar23 = (ulonglong)uVar13 & 7;
  if ((int)uVar17 == 0) {
    param_1 = (ulonglong *)0x1;
  }
  pbVar1 = (byte *)((longlong)param_1 + (ulonglong)(uVar13 >> 3));
  uVar17 = uVar11 << uVar23;
  uVar23 = (uVar14 & 1) << uVar23 | (uVar11 >> 1) >> ((ulonglong)~(uint)uVar23 & 0x3f);
  bVar21 = (byte)uVar23;
  if ((~uVar13 & 7) != 0) {
    bVar21 = pbVar1[8] & (byte)(-2 << (ulonglong)(uVar13 & 7)) | bVar21;
  }
  uVar14 = uVar23 & 0xff;
  pbVar1[8] = bVar21;
  auVar25._8_8_ = 0;
  auVar25._0_8_ = uVar17 >> 8 | uVar23 << 0x38;
  pbVar1[5] = (byte)(uVar17 >> 0x28);
  pbVar1[6] = (byte)(uVar17 >> 0x30);
  auVar26._8_8_ = 0;
  auVar26._0_8_ = uVar17 >> 0x10 | uVar14 << 0x30;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar17 >> 0x18 | uVar14 << 0x28;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar17 >> 0x20 | uVar14 << 0x20;
  auVar6._8_8_ = 0xffffffffffffffff;
  auVar6._0_8_ = 0x3130212011100100;
  auVar26 = a64_TBL(ZEXT816(0),auVar25,auVar26,auVar4,auVar5,auVar6);
  pbVar1[7] = (byte)(uVar17 >> 0x38);
  *pbVar1 = *pbVar1 & ((byte)(-1 << (ulonglong)(uVar13 & 7)) ^ 0xff) | (byte)uVar17;
  *(uint *)(pbVar1 + 1) = CONCAT13(auVar26[6],CONCAT12(auVar26[4],CONCAT11(auVar26[2],auVar26[0])));
  return;
}

