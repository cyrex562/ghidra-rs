
undefined1
__fixtfei(uchar *param_1,ulong64 param_2,compiler_rt_f128__struct_0_Abi__struct_1 *param_3)

{
  byte *pbVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  bool bVar6;
  uint uVar7;
  uchar *puVar8;
  ulonglong in_x3;
  int iVar9;
  int iVar10;
  uint uVar11;
  ulonglong uVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar13;
  int *piVar14;
  byte bVar15;
  longlong lVar16;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_50;
  ulonglong uStack_48;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_40 [2];
  
  uVar7 = 1;
  if ((param_2 != 0) &&
     (uVar11 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar7 = uVar11 & 0x1ffff, (uVar11 & 0x1fff0) != 0)) {
    uVar7 = 0x10;
  }
  uVar11 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar11 = uVar11 + 1;
  }
  uVar7 = (uVar11 + uVar7) - 1 & -uVar7;
  uVar11 = uVar7 >> 2;
  uVar18 = (ulonglong)uVar11 & 0x3fff;
  if (uVar18 < 2) {
    puVar8 = param_1;
    if ((uVar11 & 0x3fff) == 0) goto LAB_140020b28;
    if (uVar18 == 1) {
      uVar7 = __fixtfsi(param_3);
      puVar8 = (uchar *)(ulonglong)uVar7;
      *(uint *)param_1 = uVar7;
      goto LAB_140020b28;
    }
  }
  else {
    if (uVar18 == 2) {
      puVar8 = (uchar *)__fixtfdi(param_3);
      *(uchar **)param_1 = puVar8;
      goto LAB_140020b28;
    }
    if (uVar18 == 3) {
      auVar21 = (undefined1  [16])__fixtfti(param_3);
      *(int *)param_1 = auVar21._0_4_;
      *(longlong *)(param_1 + 4) = auVar21._4_8_;
      puVar8 = auVar21._0_8_;
      goto LAB_140020b28;
    }
    if (uVar18 == 4) {
      auVar21 = (undefined1  [16])__fixtfti(param_3);
      *(int *)param_1 = auVar21._0_4_;
      *(int *)(param_1 + 0xc) = auVar21._12_4_;
      *(longlong *)(param_1 + 4) = auVar21._4_8_;
      puVar8 = auVar21._0_8_;
      goto LAB_140020b28;
    }
  }
  uVar11 = (ushort)(in_x3 >> 0x30) & 0x7fff;
  uVar19 = (ulonglong)uVar7 & 0xffff;
  if (uVar11 == 0x7fff) {
    iVar10 = 0;
    pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    if (param_3 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || (in_x3 & 0xffffffffffff) != 0)
    {
      pcVar13 = param_3;
    }
  }
  else if ((in_x3 & 0x7fff000000000000) == 0) {
    if (param_3 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 && (in_x3 & 0xffffffffffff) == 0)
    {
      iVar10 = 0;
      pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    }
    else {
      uVar12 = (ulonglong)param_3 >> 0x30 | in_x3 << 0x10;
      uVar7 = (uint)LZCOUNT(uVar12);
      if (uVar12 == 0) {
        uVar7 = (int)LZCOUNT((longlong)param_3 << 0x10) + 0x40;
      }
      uVar11 = uVar7 + 1;
      pcVar17 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                ((longlong)param_3 << ((ulonglong)uVar11 & 0x3f));
      bVar6 = (uVar11 & 0x40) == 0;
      pcVar2 = pcVar17;
      if (bVar6) {
        pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                 (in_x3 << ((ulonglong)uVar11 & 0x3f) |
                 ((ulonglong)param_3 >> 1) >> ((ulonglong)~uVar11 & 0x3f));
      }
      pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      if (bVar6) {
        pcVar13 = pcVar17;
      }
      bVar6 = 0x6e < (uVar7 & 0x7f);
      if (bVar6) {
        pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      }
      if (bVar6) {
        pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      }
      iVar10 = -0x3ffe - uVar7;
      in_x3 = in_x3 & 0x8000000000000000 | (ulonglong)pcVar2 & 0xffffffffffff | 0x3ffe000000000000;
    }
  }
  else {
    iVar10 = uVar11 - 0x3ffe;
    in_x3 = in_x3 & 0x8000ffffffffffff | 0x3ffe000000000000;
    pcVar13 = param_3;
  }
  iVar9 = 0x71;
  if ((longlong)iVar10 == uVar19 * 8) {
    iVar9 = 0x72;
  }
  uVar11 = iVar10 - iVar9;
  uVar7 = uVar11 & ((int)uVar11 >> 0x1f ^ 0xffffffffU);
  if (uVar11 != 0 && iVar9 <= iVar10) {
    local_50 = pcVar13;
    uStack_48 = in_x3;
    ldexp__func_45((longdouble *)local_40,(longdouble *)&local_50,iVar9);
    param_3 = local_40[0];
  }
  auVar21 = (undefined1  [16])__fixtfti(param_3);
  uVar12 = (ulonglong)(uVar7 >> 5);
  iVar10 = -(auVar21._12_4_ >> 0x11 & 1);
  if (uVar12 != 0) {
    lVar16 = uVar12 << 2;
    puVar8 = param_1;
    do {
      lVar16 = lVar16 + -4;
      puVar8[0] = '\0';
      puVar8[1] = '\0';
      puVar8[2] = '\0';
      puVar8[3] = '\0';
      puVar8 = puVar8 + 4;
    } while (lVar16 != 0);
  }
  *(int *)(param_1 + uVar12 * 4) = iVar10 << (ulonglong)(uVar7 & 0x1f);
  if (uVar18 != uVar12 + 1) {
    lVar16 = uVar18 * 4 + uVar12 * -4 + -4;
    piVar14 = (int *)(param_1 + (uVar12 + 1) * 4);
    do {
      lVar16 = lVar16 + -4;
      *piVar14 = iVar10;
      piVar14 = piVar14 + 1;
    } while (lVar16 != 0);
  }
  uVar18 = (ulonglong)uVar7 & 7;
  if ((int)uVar19 == 0) {
    param_1 = (uchar *)0x1;
  }
  uVar19 = (auVar21._8_8_ & 0x3ffffffffffff) << uVar18;
  pbVar1 = param_1 + (uVar7 >> 3);
  lVar16 = auVar21._0_8_ << uVar18;
  bVar15 = (byte)(uVar19 >> 0x30);
  uVar19 = uVar19 | (auVar21._0_8_ >> 1) >> ((ulonglong)~(uint)uVar18 & 0x3f);
  if ((uVar7 & 7) != 6) {
    if ((uVar7 & 7) == 7) {
      pbVar1[0xf] = pbVar1[0xf] & 0xfe | (byte)(auVar21._12_4_ >> 0x11) & 1;
    }
    else {
      bVar15 = pbVar1[0xe] & (byte)(-2 << (ulonglong)(uVar7 + 1 & 7)) | bVar15;
    }
  }
  puVar8 = (uchar *)(uVar19 >> 0x10 & 0xffffffffff);
  pbVar1[0xe] = bVar15;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = uVar19 >> 8 & 0xffffffffffff;
  auVar21._8_8_ = 0;
  auVar21._0_8_ = puVar8;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar19 >> 0x18 & 0xffffffff;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar19 >> 0x20 & 0xffffff;
  auVar5._8_8_ = 0xffffffffffffffff;
  auVar5._0_8_ = 0x3130212011100100;
  auVar21 = a64_TBL(ZEXT816(0),auVar20,auVar21,auVar3,auVar4,auVar5);
  pbVar1[0xd] = (byte)(uVar19 >> 0x28);
  *pbVar1 = *pbVar1 & ((byte)(-1 << uVar18) ^ 0xff) | (byte)lVar16;
  *(uint *)(pbVar1 + 9) = CONCAT13(auVar21[6],CONCAT12(auVar21[4],CONCAT11(auVar21[2],auVar21[0])));
  *(ulonglong *)(pbVar1 + 1) = CONCAT17((char)uVar19,(int7)((ulonglong)lVar16 >> 8));
LAB_140020b28:
  return (char)puVar8;
}

