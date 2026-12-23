
undefined1 __fixxfei(uchar *param_1,ulong64 param_2,compiler_rt_f80__struct_2_Abi *param_3)

{
  byte *pbVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  bool bVar5;
  ushort uVar6;
  uint in_w3;
  uint uVar7;
  undefined4 uVar8;
  int iVar9;
  ulonglong uVar10;
  undefined4 uVar11;
  uint uVar12;
  ulonglong uVar13;
  undefined4 uVar14;
  int iVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  int *piVar18;
  longlong lVar19;
  byte bVar20;
  uchar *puVar21;
  ulonglong uVar22;
  undefined8 uVar23;
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  compiler_rt_f80__struct_2_Abi *local_60;
  ushort local_58;
  compiler_rt_f80__struct_2_Abi *local_50;
  ushort local_48;
  
  uVar6 = (ushort)in_w3;
  uVar7 = 1;
  if ((param_2 != 0) &&
     (uVar12 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar7 = uVar12 & 0x1ffff, (uVar12 & 0x1fff0) != 0)) {
    uVar7 = 0x10;
  }
  uVar12 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar12 = uVar12 + 1;
  }
  uVar7 = (uVar12 + uVar7) - 1 & -uVar7;
  uVar12 = uVar7 >> 2;
  uVar22 = (ulonglong)uVar12 & 0x3fff;
  if (uVar22 < 2) {
    if ((uVar12 & 0x3fff) == 0) goto LAB_1400212bc;
    if (uVar22 == 1) {
      uVar7 = (int)(short)uVar6 & 0x7fff;
      if (uVar7 < 0x3fff) {
        param_1[0] = '\0';
        param_1[1] = '\0';
        param_1[2] = '\0';
        param_1[3] = '\0';
      }
      else if (uVar7 < 0x401e) {
        uVar7 = 0x3e - (int)(short)uVar6;
        iVar15 = 0;
        if ((uVar7 & 0x40) == 0) {
          iVar15 = (int)((ulonglong)param_3 >> ((ulonglong)(uVar7 & 0x7f) & 0x3f));
        }
        iVar9 = -iVar15;
        if (-1 < (short)uVar6) {
          iVar9 = iVar15;
        }
        *(int *)param_1 = iVar9;
      }
      else {
        *(uint *)param_1 = (int)(short)uVar6 >> 0xf ^ 0x7fffffff;
      }
      goto LAB_1400212bc;
    }
  }
  else {
    if (uVar22 == 2) {
      uVar7 = (int)(short)uVar6 & 0x7fff;
      if (uVar7 < 0x3fff) {
        param_1[0] = '\0';
        param_1[1] = '\0';
        param_1[2] = '\0';
        param_1[3] = '\0';
        param_1[4] = '\0';
        param_1[5] = '\0';
        param_1[6] = '\0';
        param_1[7] = '\0';
      }
      else if (uVar7 < 0x403e) {
        uVar7 = 0x3e - (int)(short)uVar6;
        uVar22 = 0;
        if ((uVar7 & 0x40) == 0) {
          uVar22 = (ulonglong)param_3 >> ((ulonglong)(uVar7 & 0x7f) & 0x3f);
        }
        uVar16 = -uVar22;
        if (-1 < (short)uVar6) {
          uVar16 = uVar22;
        }
        *(ulonglong *)param_1 = uVar16;
      }
      else {
        *(ulonglong *)param_1 = ((longlong)(short)uVar6 << 0x20) >> 0x2f ^ 0x7fffffffffffffff;
      }
      goto LAB_1400212bc;
    }
    if (uVar22 == 3) {
      uVar7 = in_w3 & 0x7fff;
      if (uVar7 < 0x3fff) {
        uVar16 = 0;
        uVar7 = 0;
        uVar12 = 0;
      }
      else if (uVar7 < 0x407e) {
        if (uVar7 < 0x403e) {
          uVar12 = 0;
          uVar22 = 0;
          if ((0x3e - uVar7 & 0x40) == 0) {
            uVar22 = (ulonglong)param_3 >> ((ulonglong)(0x3e - uVar7 & 0x7f) & 0x3f);
          }
        }
        else {
          uVar7 = uVar7 + 0x42;
          uVar16 = (longlong)param_3 << ((ulonglong)(uVar7 & 0x7f) & 0x3f);
          bVar5 = (uVar7 & 0x40) == 0;
          uVar22 = uVar16;
          if (bVar5) {
            uVar22 = ((ulonglong)param_3 >> 1) >> ((ulonglong)~uVar7 & 0x3f);
          }
          uVar12 = (uint)uVar22;
          uVar22 = 0;
          if (bVar5) {
            uVar22 = uVar16;
          }
        }
        uVar16 = uVar22;
        if (0x7fffffff < (uint)(int)(short)uVar6) {
          uVar16 = -uVar22;
          uVar12 = -(uVar12 + (uVar22 != 0));
        }
        uVar7 = (uint)(uVar16 >> 0x20);
      }
      else {
        uVar7 = ~((int)(short)uVar6 >> 0xf);
        uVar16 = (ulonglong)uVar7;
        uVar12 = uVar7;
      }
      *(int *)param_1 = (int)uVar16;
      *(uint *)(param_1 + 4) = uVar7;
      *(uint *)(param_1 + 8) = uVar12;
      goto LAB_1400212bc;
    }
    if (uVar22 == 4) {
      uVar7 = in_w3 & 0x7fff;
      if (uVar7 < 0x3fff) {
        uVar8 = 0;
        uVar23 = 0;
        uVar11 = 0;
      }
      else {
        if (uVar7 < 0x407e) {
          if (uVar7 < 0x403e) {
            uVar22 = 0;
            uVar13 = 0;
            if ((0x3e - uVar7 & 0x40) == 0) {
              uVar13 = (ulonglong)param_3 >> ((ulonglong)(0x3e - uVar7 & 0x7f) & 0x3f);
            }
          }
          else {
            uVar7 = uVar7 + 0x42;
            uVar16 = (longlong)param_3 << ((ulonglong)(uVar7 & 0x7f) & 0x3f);
            bVar5 = (uVar7 & 0x40) == 0;
            uVar22 = uVar16;
            if (bVar5) {
              uVar22 = ((ulonglong)param_3 >> 1) >> ((ulonglong)~uVar7 & 0x3f);
            }
            uVar13 = 0;
            if (bVar5) {
              uVar13 = uVar16;
            }
          }
          if (0x7fffffff < (uint)(int)(short)uVar6) {
            uVar22 = -(uVar22 + (uVar13 != 0));
            uVar13 = -uVar13;
          }
          uVar14 = (undefined4)(uVar13 >> 0x20);
        }
        else {
          uVar22 = (longlong)((ulonglong)(uint)(int)(short)uVar6 << 0x20) >> 0x2f;
          uVar13 = ~uVar22;
          uVar22 = uVar22 ^ 0x7fffffffffffffff;
          uVar14 = (undefined4)(uVar13 >> 0x20);
          uVar13 = uVar13 & 0xffffffff;
        }
        uVar11 = (undefined4)(uVar22 >> 0x20);
        uVar8 = (undefined4)uVar13;
        uVar23 = CONCAT44((int)uVar22,uVar14);
      }
      *(undefined4 *)param_1 = uVar8;
      *(undefined8 *)(param_1 + 4) = uVar23;
      *(undefined4 *)(param_1 + 0xc) = uVar11;
      goto LAB_1400212bc;
    }
  }
  uVar16 = (ulonglong)uVar7 & 0xffff;
  local_60 = param_3;
  local_58 = uVar6;
  if ((in_w3 & 0x7fff) == 0x7fff) {
    iVar15 = 0;
  }
  else if ((in_w3 & 0x7fff) == 0) {
    if (param_3 == (compiler_rt_f80__struct_2_Abi *)0x0) {
      iVar15 = 0;
      local_60 = (compiler_rt_f80__struct_2_Abi *)0x0;
    }
    else {
      iVar15 = -0x3ffd - (int)LZCOUNT(param_3);
      local_60 = (compiler_rt_f80__struct_2_Abi *)((longlong)param_3 << (LZCOUNT(param_3) & 0x3fU));
      local_58 = uVar6 & 0x8000 | 0x3ffe;
    }
  }
  else {
    iVar15 = (in_w3 & 0x7fff) - 0x3ffe;
    local_58 = uVar6 & 0x8000 | 0x3ffe;
  }
  iVar9 = 0x40;
  if ((longlong)iVar15 == uVar16 * 8) {
    iVar9 = 0x41;
  }
  uVar12 = iVar15 - iVar9;
  uVar7 = uVar12 & ((int)uVar12 >> 0x1f ^ 0xffffffffU);
  if (uVar12 == 0 || iVar15 < iVar9) {
    uVar12 = in_w3 & 0x7fff;
    local_50 = param_3;
    if (uVar12 < 0x3fff) goto LAB_1400210fc;
LAB_140021120:
    if (uVar12 < 0x407e) {
      if (uVar12 < 0x403e) {
        uVar13 = 0;
        uVar17 = 0;
        if ((0x3e - uVar12 & 0x40) == 0) {
          uVar17 = (ulonglong)local_50 >> ((ulonglong)(0x3e - uVar12 & 0x7f) & 0x3f);
        }
      }
      else {
        uVar12 = uVar12 + 0x42;
        uVar10 = (longlong)local_50 << ((ulonglong)(uVar12 & 0x7f) & 0x3f);
        bVar5 = (uVar12 & 0x40) == 0;
        uVar13 = uVar10;
        if (bVar5) {
          uVar13 = ((ulonglong)local_50 >> 1) >> ((ulonglong)~uVar12 & 0x3f);
        }
        uVar17 = 0;
        if (bVar5) {
          uVar17 = uVar10;
        }
      }
      uVar10 = uVar17;
      if (0x7fffffff < (uint)(int)(short)uVar6) {
        uVar10 = -uVar17;
        uVar13 = -(uVar13 + (uVar17 != 0));
      }
    }
    else {
      uVar10 = ~((longlong)((ulonglong)(uint)(int)(short)uVar6 << 0x20) >> 0x2f);
      uVar13 = uVar10;
    }
  }
  else {
    ldexp__func_48((float10 *)&local_50,(float10 *)&local_60,iVar9);
    uVar12 = local_48 & 0x7fff;
    uVar6 = local_48;
    if (0x3ffe < uVar12) goto LAB_140021120;
LAB_1400210fc:
    uVar10 = 0;
    uVar13 = 0;
  }
  uVar17 = (ulonglong)(uVar7 >> 5);
  iVar15 = -((uint)uVar13 & 1);
  if (uVar17 != 0) {
    lVar19 = uVar17 << 2;
    puVar21 = param_1;
    do {
      lVar19 = lVar19 + -4;
      puVar21[0] = '\0';
      puVar21[1] = '\0';
      puVar21[2] = '\0';
      puVar21[3] = '\0';
      puVar21 = puVar21 + 4;
    } while (lVar19 != 0);
  }
  *(int *)(param_1 + uVar17 * 4) = iVar15 << (ulonglong)(uVar7 & 0x1f);
  if (uVar22 != uVar17 + 1) {
    lVar19 = uVar22 * 4 + uVar17 * -4 + -4;
    piVar18 = (int *)(param_1 + (uVar17 + 1) * 4);
    do {
      lVar19 = lVar19 + -4;
      *piVar18 = iVar15;
      piVar18 = piVar18 + 1;
    } while (lVar19 != 0);
  }
  uVar22 = (ulonglong)uVar7 & 7;
  puVar21 = param_1;
  if ((int)uVar16 == 0) {
    puVar21 = (uchar *)0x1;
  }
  pbVar1 = puVar21 + (uVar7 >> 3);
  uVar16 = uVar10 << uVar22;
  uVar22 = (uVar13 & 1) << uVar22 | (uVar10 >> 1) >> ((ulonglong)~(uint)uVar22 & 0x3f);
  bVar20 = (byte)uVar22;
  if ((~uVar7 & 7) != 0) {
    bVar20 = pbVar1[8] & (byte)(-2 << (ulonglong)(uVar7 & 7)) | bVar20;
  }
  uVar13 = uVar22 & 0xff;
  pbVar1[8] = bVar20;
  auVar24._8_8_ = 0;
  auVar24._0_8_ = uVar16 >> 8 | uVar22 << 0x38;
  pbVar1[5] = (byte)(uVar16 >> 0x28);
  pbVar1[6] = (byte)(uVar16 >> 0x30);
  auVar25._8_8_ = 0;
  auVar25._0_8_ = uVar16 >> 0x10 | uVar13 << 0x30;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar16 >> 0x18 | uVar13 << 0x28;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar16 >> 0x20 | uVar13 << 0x20;
  auVar4._8_8_ = 0xffffffffffffffff;
  auVar4._0_8_ = 0x3130212011100100;
  auVar25 = a64_TBL(ZEXT816(0),auVar24,auVar25,auVar2,auVar3,auVar4);
  pbVar1[7] = (byte)(uVar16 >> 0x38);
  *pbVar1 = *pbVar1 & ((byte)(-1 << (ulonglong)(uVar7 & 7)) ^ 0xff) | (byte)uVar16;
  *(uint *)(pbVar1 + 1) = CONCAT13(auVar25[6],CONCAT12(auVar25[4],CONCAT11(auVar25[2],auVar25[0])));
LAB_1400212bc:
  return (char)param_1;
}

