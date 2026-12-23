
int rem_pio2l__func_42(float10 *param_1,float10 (*param_2) [2])

{
  undefined2 uVar1;
  double *pdVar2;
  unkbyte10 Var3;
  compiler_rt_f80__struct_2_Abi cVar4;
  compiler_rt_f80__struct_2_Abi cVar5;
  unkbyte10 Var6;
  unkbyte10 Var7;
  unkbyte10 Var8;
  unkbyte10 Var9;
  int iVar10;
  int in_w5;
  ulong64 in_x6;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ushort uVar16;
  ushort uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  ushort uVar21;
  double dVar22;
  compiler_rt_f80__struct_2_Abi *pcVar23;
  compiler_rt_f80__struct_2_Abi *pcVar24;
  compiler_rt_f80__struct_2_Abi *pcVar25;
  compiler_rt_f80__struct_2_Abi *pcVar26;
  undefined8 uVar27;
  double dVar28;
  compiler_rt_f80__struct_2_Abi cVar29;
  compiler_rt_f80__struct_2_Abi cVar30;
  compiler_rt_f80__struct_2_Abi cVar31;
  __const_f64 _Var32;
  __f64 _Var33;
  uint local_dc;
  compiler_rt_f80__struct_2_Abi *local_d8;
  undefined2 local_d0;
  compiler_rt_f80__struct_2_Abi *local_c8;
  short local_c0;
  double local_b8 [2];
  ulonglong local_a8;
  double local_a0;
  double dStack_98;
  compiler_rt_f80__struct_2_Abi *local_90;
  ushort local_88;
  compiler_rt_f80__struct_2_Abi *local_80;
  ushort local_78;
  compiler_rt_f80__struct_2_Abi *local_70;
  ushort local_68;
  
  local_d8 = *(compiler_rt_f80__struct_2_Abi **)param_1;
  uVar17 = *(ushort *)((longlong)param_1 + 8);
  uVar19 = uVar17 & 0x7fff;
  if (0x4018c90e < ((uint)(ushort)((ulonglong)local_d8 >> 0x30) | (uVar17 & 0x7fff) << 0x10)) {
    if (uVar19 == 0x7fff) {
      local_88 = *(ushort *)((longlong)param_1 + 8);
      local_78 = local_88 ^ 0x8000;
      local_90 = local_d8;
      local_80 = local_d8;
      add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
      *(compiler_rt_f80__struct_2_Abi **)*param_2 = local_70;
      *(ulonglong *)((longlong)*param_2 + 8) = (ulonglong)local_68;
      uVar27 = *(undefined8 *)*param_2;
      *(undefined8 *)((longlong)*param_2 + 0x18) = *(undefined8 *)((longlong)*param_2 + 8);
      *(undefined8 *)(*param_2 + 1) = uVar27;
      return 0;
    }
    uVar11 = (ulonglong)uVar17 & 0x7fff;
    iVar10 = (int)uVar11;
    local_d0 = (undefined2)uVar19;
    if (iVar10 == 0x7fff) {
      iVar10 = -0x80000000;
      if (0xffffffffffff8000 < ~uVar11 ||
          CARRY8(~uVar11 + 0x7fff,
                 (ulonglong)(local_d8 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000001))) {
        iVar10 = 0x7fffffff;
      }
    }
    else if (iVar10 == 0) {
      if (local_d8 == (compiler_rt_f80__struct_2_Abi *)0x0 && (uVar17 & 0x7fff) == 0) {
        iVar10 = -0x80000000;
      }
      else {
        uVar11 = (ulonglong)local_d8 >> 0x10 | uVar11 << 0x30;
        iVar10 = (int)LZCOUNT(uVar11);
        if (uVar11 == 0) {
          iVar10 = (int)LZCOUNT((longlong)local_d8 << 0x30) + 0x40;
        }
        iVar10 = -0x3fee - iVar10;
      }
    }
    else {
      iVar10 = iVar10 + -0x3fff;
    }
    ldexp__func_48((float10 *)&local_c8,(float10 *)&local_d8,0x17 - iVar10);
    uVar20 = (int)local_c0 & 0x7fff;
    if (uVar20 < 0x3fff) {
      uVar18 = 0;
    }
    else if (uVar20 < 0x401e) {
      uVar18 = 0x3e - (int)local_c0;
      uVar20 = 0;
      if ((uVar18 & 0x40) == 0) {
        uVar20 = (uint)((ulonglong)local_c8 >> ((ulonglong)(uVar18 & 0x7f) & 0x3f));
      }
      uVar18 = -uVar20;
      if (-1 < local_c0) {
        uVar18 = uVar20;
      }
    }
    else {
      uVar18 = (int)local_c0 >> 0xf ^ 0x7fffffff;
    }
    local_b8[0] = (double)(int)uVar18;
    dVar22 = ABS(local_b8[0]);
    if ((longlong)dVar22 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
      uVar21 = (ushort)((ulonglong)dVar22 >> 0x34) + 0x3c00;
      local_80 = (compiler_rt_f80__struct_2_Abi *)
                 ((longlong)local_b8[0] << 0xb | 0x8000000000000000);
    }
    else if ((ulonglong)dVar22 >> 0x34 < 0x7ff) {
      if (dVar22 == 0.0) {
        uVar21 = 0;
        local_80 = (compiler_rt_f80__struct_2_Abi *)0x0;
      }
      else {
        uVar20 = (int)LZCOUNT(dVar22) + 0x75U & 0x7f;
        local_80 = (compiler_rt_f80__struct_2_Abi *)
                   ((longlong)dVar22 << ((ulonglong)(uVar20 + 0xb) & 0x3f) | 0x8000000000000000);
        uVar21 = (ushort)((ulonglong)dVar22 >> ((ulonglong)(0x34 - uVar20) & 0x3f)) ^ 1 |
                 0x3c01U - (short)uVar20;
      }
    }
    else {
      uVar21 = 0x7fff;
      local_80 = (compiler_rt_f80__struct_2_Abi *)
                 ((longlong)local_b8[0] << 0xb | 0x8000000000000000);
    }
    local_90 = local_c8;
    uVar16 = 0;
    if (0x7fffffff < uVar18) {
      uVar16 = 0x8000;
    }
    local_88 = local_c0;
    local_78 = (uVar21 | uVar16) ^ 0x8000;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    cVar29 = __mulxf3(local_70,(compiler_rt_f80__struct_2_Abi *)(ulonglong)local_68);
    local_90 = (compiler_rt_f80__struct_2_Abi *)cVar29.mantissa;
    uVar20 = cVar29._8_4_ & 0x7fff;
    local_88 = cVar29.exponent;
    iVar10 = (int)(short)local_88;
    uVar18 = 0;
    if (0x3ffe < uVar20) {
      if (uVar20 < 0x401e) {
        uVar20 = 0;
        if ((0x3eU - iVar10 & 0x40) == 0) {
          uVar20 = (uint)((ulonglong)local_90 >> ((ulonglong)(0x3eU - iVar10 & 0x7f) & 0x3f));
        }
        uVar18 = -uVar20;
        if (-1 < iVar10) {
          uVar18 = uVar20;
        }
      }
      else {
        uVar18 = iVar10 >> 0xf ^ 0x7fffffff;
      }
    }
    local_b8[1] = (double)(int)uVar18;
    dVar22 = ABS(local_b8[1]);
    if ((longlong)dVar22 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
      uVar21 = (ushort)((ulonglong)dVar22 >> 0x34) + 0x3c00;
      local_80 = (compiler_rt_f80__struct_2_Abi *)
                 ((longlong)local_b8[1] << 0xb | 0x8000000000000000);
    }
    else if ((ulonglong)dVar22 >> 0x34 < 0x7ff) {
      if (dVar22 == 0.0) {
        uVar21 = 0;
        local_80 = (compiler_rt_f80__struct_2_Abi *)0x0;
      }
      else {
        uVar20 = (int)LZCOUNT(dVar22) + 0x75U & 0x7f;
        local_80 = (compiler_rt_f80__struct_2_Abi *)
                   ((longlong)dVar22 << ((ulonglong)(uVar20 + 0xb) & 0x3f) | 0x8000000000000000);
        uVar21 = (ushort)((ulonglong)dVar22 >> ((ulonglong)(0x34 - uVar20) & 0x3f)) ^ 1 |
                 0x3c01U - (short)uVar20;
      }
    }
    else {
      uVar21 = 0x7fff;
      local_80 = (compiler_rt_f80__struct_2_Abi *)
                 ((longlong)local_b8[1] << 0xb | 0x8000000000000000);
    }
    uVar16 = 0;
    if (0x7fffffff < uVar18) {
      uVar16 = 0x8000;
    }
    local_78 = (uVar21 | uVar16) ^ 0x8000;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    cVar29 = __mulxf3(local_70,(compiler_rt_f80__struct_2_Abi *)(ulonglong)local_68);
    uVar11 = cVar29.mantissa;
    uVar20 = cVar29._8_4_ & 0x7fff;
    uVar14 = uVar11 & 0x7fffffffffffffff;
    if ((uVar20 - 0x3c01 & 0xffff) < (uVar20 - 0x43ff & 0xffff)) {
      uVar12 = uVar14 >> 0xb | cVar29._8_8_ << 0x34;
      if ((uVar11 & 0x7ff) < 0x401) {
        uVar12 = uVar12 + 0x4000000000000000;
        if ((uVar11 & 0x7ff) == 0x400) {
          uVar12 = uVar12 + (uVar14 >> 0xb & 1);
        }
      }
      else {
        uVar12 = uVar12 + 0x4000000000000001;
      }
    }
    else if ((uVar20 == 0x7fff) && (uVar14 != 0)) {
      uVar12 = uVar11 >> 0xb | 0x7ff8000000000000;
    }
    else if (uVar20 < 0x43ff) {
      if (uVar20 < 0x3bc1) {
        uVar12 = 0;
      }
      else {
        uVar11 = (ulonglong)-cVar29._8_4_;
        uVar15 = uVar14 >> (uVar11 & 0x3f);
        uVar11 = uVar15 & 0x7ff | (ulonglong)(uVar14 << (uVar11 & 0x3f) != 0);
        uVar12 = uVar15 >> 0xb;
        if (uVar11 < 0x401) {
          if (uVar11 == 0x400) {
            uVar12 = (uVar15 >> 0xb & 1) + uVar12;
          }
        }
        else {
          uVar12 = uVar12 + 1;
        }
      }
    }
    else {
      uVar12 = 0x7ff0000000000000;
    }
    local_a8 = uVar12 | (cVar29._8_8_ >> 0xf) << 0x3f;
    lVar13 = 2;
    do {
      pdVar2 = local_b8 + lVar13;
      lVar13 = lVar13 + -1;
    } while (*pdVar2 == 0.0);
    _Var33.ptr = (ulonglong)(uVar19 - 0x4016);
    _Var32.len = (ulong64)&local_a0;
    _Var32.ptr = local_b8;
    _Var33.len._0_4_ = (int)lVar13 + 2;
    _Var33.len._4_4_ = 0;
    iVar10 = rem_pio2_large(_Var32,_Var33,2,in_w5,in_x6);
    dVar28 = dStack_98 + local_a0;
    dVar22 = ABS(dVar28);
    dStack_98 = dStack_98 - (dVar28 - local_a0);
    uVar11 = (longlong)dVar22 + 0xfff0000000000000U >> 0x35;
    if ((short)uVar17 < 0) {
      if (uVar11 < 0x3ff) {
        uVar17 = (ushort)((ulonglong)dVar22 >> 0x34) + 0x3c00;
        uVar11 = (longlong)dVar28 << 0xb | 0x8000000000000000;
      }
      else if ((ulonglong)dVar22 >> 0x34 < 0x7ff) {
        if (dVar22 == 0.0) {
          uVar11 = 0;
          uVar17 = 0;
        }
        else {
          uVar19 = (int)LZCOUNT(dVar22) + 0x75U & 0x7f;
          uVar11 = (longlong)dVar22 << ((ulonglong)(uVar19 + 0xb) & 0x3f) | 0x8000000000000000;
          uVar17 = (ushort)((ulonglong)dVar22 >> ((ulonglong)(0x34 - uVar19) & 0x3f)) ^ 1 |
                   0x3c01U - (short)uVar19;
        }
      }
      else {
        uVar17 = 0x7fff;
        uVar11 = (longlong)dVar28 << 0xb | 0x8000000000000000;
      }
      *(ulonglong *)*param_2 = uVar11;
      dVar22 = ABS(dStack_98);
      uVar21 = 0;
      if (0x7fffffffffffffff < (ulonglong)dVar28) {
        uVar21 = 0x8000;
      }
      *(ushort *)((longlong)*param_2 + 8) = (uVar17 | uVar21) ^ 0x8000;
      if ((longlong)dVar22 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
        uVar17 = (ushort)((ulonglong)dVar22 >> 0x34) + 0x3c00;
        uVar11 = (longlong)dStack_98 << 0xb | 0x8000000000000000;
      }
      else if ((ulonglong)dVar22 >> 0x34 < 0x7ff) {
        if (dVar22 == 0.0) {
          uVar17 = 0;
          uVar11 = 0;
        }
        else {
          uVar19 = (int)LZCOUNT(dVar22) + 0x75U & 0x7f;
          uVar11 = (longlong)dVar22 << ((ulonglong)(uVar19 + 0xb) & 0x3f) | 0x8000000000000000;
          uVar17 = (ushort)((ulonglong)dVar22 >> ((ulonglong)(0x34 - uVar19) & 0x3f)) ^ 1 |
                   0x3c01U - (short)uVar19;
        }
      }
      else {
        uVar17 = 0x7fff;
        uVar11 = (longlong)dStack_98 << 0xb | 0x8000000000000000;
      }
      *(ulonglong *)(*param_2 + 1) = uVar11;
      uVar21 = 0;
      if (0x7fffffffffffffff < (ulonglong)dStack_98) {
        uVar21 = 0x8000;
      }
      *(ushort *)((longlong)*param_2 + 0x18) = (uVar17 | uVar21) ^ 0x8000;
      return -iVar10;
    }
    if (uVar11 < 0x3ff) {
      uVar19 = (uint)((ulonglong)dVar22 >> 0x34) + 0x3c00;
      uVar11 = (longlong)dVar28 << 0xb | 0x8000000000000000;
    }
    else if ((ulonglong)dVar22 >> 0x34 < 0x7ff) {
      if (dVar22 == 0.0) {
        uVar19 = 0;
        uVar11 = 0;
      }
      else {
        uVar19 = (int)LZCOUNT(dVar22) + 0x75U & 0x7f;
        uVar11 = (longlong)dVar22 << ((ulonglong)(uVar19 + 0xb) & 0x3f) | 0x8000000000000000;
        uVar19 = (uint)((ulonglong)dVar22 >> ((ulonglong)(0x34 - uVar19) & 0x3f)) ^ 1 |
                 0x3c01 - uVar19;
      }
    }
    else {
      uVar19 = 0x7fff;
      uVar11 = (longlong)dVar28 << 0xb | 0x8000000000000000;
    }
    dVar22 = ABS(dStack_98);
    uVar20 = 0;
    if (0x7fffffffffffffff < (ulonglong)dVar28) {
      uVar20 = 0xffff8000;
    }
    *(ulonglong *)*param_2 = uVar11;
    *(ulonglong *)((longlong)*param_2 + 8) = (ulonglong)(uVar19 | uVar20) & 0xffff;
    if ((longlong)dVar22 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
      uVar19 = (uint)((ulonglong)dVar22 >> 0x34) + 0x3c00;
      uVar11 = (longlong)dStack_98 << 0xb | 0x8000000000000000;
    }
    else if ((ulonglong)dVar22 >> 0x34 < 0x7ff) {
      if (dVar22 == 0.0) {
        uVar11 = 0;
        uVar19 = 0;
      }
      else {
        uVar19 = (int)LZCOUNT(dVar22) + 0x75U & 0x7f;
        uVar11 = (longlong)dVar22 << ((ulonglong)(uVar19 + 0xb) & 0x3f) | 0x8000000000000000;
        uVar19 = (uint)((ulonglong)dVar22 >> ((ulonglong)(0x34 - uVar19) & 0x3f)) ^ 1 |
                 0x3c01 - uVar19;
      }
    }
    else {
      uVar19 = 0x7fff;
      uVar11 = (longlong)dStack_98 << 0xb | 0x8000000000000000;
    }
    uVar20 = 0;
    if (0x7fffffffffffffff < (ulonglong)dStack_98) {
      uVar20 = 0xffff8000;
    }
    *(ulonglong *)(*param_2 + 1) = uVar11;
    *(ulonglong *)((longlong)*param_2 + 0x18) = (ulonglong)(uVar19 | uVar20) & 0xffff;
    return iVar10;
  }
  cVar29 = __mulxf3(local_d8,*(compiler_rt_f80__struct_2_Abi **)((longlong)param_1 + 8));
  local_90 = (compiler_rt_f80__struct_2_Abi *)cVar29.mantissa;
  local_88 = cVar29.exponent;
  local_80 = (compiler_rt_f80__struct_2_Abi *)0xc000000000000000;
  local_78 = 0x403e;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  local_80 = (compiler_rt_f80__struct_2_Abi *)0xc000000000000000;
  local_90 = local_70;
  local_88 = local_68;
  local_78 = 0xc03e;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  pcVar24 = local_70;
  pcVar23 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_68;
  cVar5.exponent = local_68;
  cVar5.mantissa = (ulong64)local_70;
  cVar4.exponent = local_68;
  cVar4.mantissa = (ulong64)local_70;
  cVar31.exponent = local_68;
  cVar31.mantissa = (ulong64)local_70;
  cVar29.exponent = local_68;
  cVar29.mantissa = (ulong64)local_70;
  cVar5._10_6_ = 0;
  cVar4._10_6_ = 0;
  cVar31._10_6_ = 0;
  cVar29._10_6_ = 0;
  if ((local_68 & 0x7fff) < 0x3fff) {
    local_dc = 0;
  }
  else {
    iVar10 = (int)(short)local_68;
    if ((local_68 & 0x7fff) < 0x401e) {
      uVar20 = 0;
      if ((0x3eU - iVar10 & 0x40) == 0) {
        uVar20 = (uint)((ulonglong)local_70 >> ((ulonglong)(0x3eU - iVar10 & 0x7f) & 0x3f));
      }
      local_dc = -uVar20;
      if (-1 < iVar10) {
        local_dc = uVar20;
      }
    }
    else {
      local_dc = iVar10 >> 0xf ^ 0x7fffffff;
    }
  }
  local_dc = local_dc & 0x7fffffff;
  cVar30 = __mulxf3(local_70,pcVar23);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar30.mantissa;
  local_90 = *(compiler_rt_f80__struct_2_Abi **)param_1;
  local_78 = cVar30.exponent ^ 0x8000;
  local_88 = (ushort)*(undefined8 *)((longlong)param_1 + 8);
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  uVar21 = local_68;
  pcVar25 = local_70;
  Var9 = CONCAT28(local_68,local_70);
  Var8 = CONCAT28(local_68,local_70);
  Var7 = CONCAT28(local_68,local_70);
  Var6 = CONCAT28(local_68,local_70);
  cVar30 = __mulxf3(pcVar24,pcVar23);
  Var3 = cVar30._0_10_;
  uVar17 = cVar30.exponent ^ 0x8000;
  local_90 = pcVar25;
  local_88 = uVar21;
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar30.mantissa;
  local_78 = uVar17;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  if ((((local_68 ^ 0xffff) & 0x7fff) == 0) &&
     (local_70 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) {
LAB_1400098a4:
    local_90 = pcVar25;
    local_88 = uVar21;
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar30.mantissa;
    local_78 = uVar17;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    if (((local_68 ^ 0xffff) & 0x7fff) == 0) {
      if (local_70 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) goto LAB_1400098e4;
    }
    else {
LAB_1400098e4:
      cVar29 = cVar31;
      Var6 = Var7;
      if (-1 < (short)local_68) {
        cVar29 = cVar4;
        Var6 = Var8;
        if (local_70 != (compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c235 || local_68 != 0x3ffe) {
          cVar29 = cVar5;
          Var6 = Var9;
          if (0x3ffe < (ulonglong)local_68 ||
              CARRY8((ulonglong)local_68 - 0x3fff,
                     (ulonglong)((compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c234 < local_70))) {
            local_dc = local_dc + 1;
            cVar29 = __addxf3(pcVar24,pcVar23);
            goto LAB_1400099a8;
          }
        }
      }
    }
  }
  else {
    if ((-1 < (short)local_68) ||
       ((local_70 == (compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c235 && local_68 == 0xbffe ||
        (0xffffffffffff4001 < ~(ulonglong)local_68 ||
         CARRY8(~(ulonglong)local_68 + 0xbffe,
                (ulonglong)(local_70 < (compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c235))))))
    goto LAB_1400098a4;
    local_dc = local_dc - 1;
    cVar29 = __subxf3(pcVar24,pcVar23);
LAB_1400099a8:
    __mulxf3((compiler_rt_f80__struct_2_Abi *)cVar29.mantissa,cVar29._8_8_);
    cVar31 = __subxf3(*(compiler_rt_f80__struct_2_Abi **)param_1,
                      *(compiler_rt_f80__struct_2_Abi **)((longlong)param_1 + 8));
    Var6 = cVar31._0_10_;
    cVar31 = __mulxf3((compiler_rt_f80__struct_2_Abi *)cVar29.mantissa,cVar29._8_8_);
    Var3 = cVar31._0_10_;
  }
  pcVar25 = (compiler_rt_f80__struct_2_Abi *)Var6;
  pcVar24 = cVar29._8_8_;
  pcVar23 = (compiler_rt_f80__struct_2_Abi *)cVar29.mantissa;
  local_80 = (compiler_rt_f80__struct_2_Abi *)Var3;
  local_78 = (ushort)((unkuint10)Var3 >> 0x40) ^ 0x8000;
  uVar1 = (undefined2)((unkuint10)Var6 >> 0x40);
  local_90 = pcVar25;
  local_88 = uVar1;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  *(compiler_rt_f80__struct_2_Abi **)*param_2 = local_70;
  *(ulonglong *)((longlong)*param_2 + 8) = (ulonglong)local_68;
  if (0x16 < (int)(uVar19 - (local_68 & 0x7fff))) {
    cVar29 = __mulxf3(pcVar23,pcVar24);
    uVar17 = cVar29.exponent ^ 0x8000;
    local_90 = pcVar25;
    local_88 = uVar1;
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar29.mantissa;
    local_78 = uVar17;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    uVar21 = local_68;
    pcVar26 = local_70;
    cVar31 = __mulxf3(pcVar23,pcVar24);
    local_78 = uVar21 ^ 0x8000;
    local_80 = pcVar26;
    local_90 = pcVar25;
    local_88 = uVar1;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_90 = local_70;
    local_88 = local_68;
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar29.mantissa;
    local_78 = uVar17;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_78 = local_68 ^ 0x8000;
    local_88 = cVar31.exponent;
    local_80 = local_70;
    local_90 = (compiler_rt_f80__struct_2_Abi *)cVar31.mantissa;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    Var3 = CONCAT28(local_68,local_70);
    local_90 = pcVar26;
    local_78 = local_68 ^ 0x8000;
    local_88 = uVar21;
    local_80 = local_70;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    *(compiler_rt_f80__struct_2_Abi **)*param_2 = local_70;
    *(ulonglong *)((longlong)*param_2 + 8) = (ulonglong)local_68;
    if ((int)(uVar19 - (local_68 & 0x7fff)) < 0x3e) {
      local_88 = uVar21;
      goto LAB_140009cc4;
    }
    cVar29 = __mulxf3(pcVar23,pcVar24);
    uVar17 = cVar29.exponent ^ 0x8000;
    local_90 = pcVar26;
    local_88 = uVar21;
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar29.mantissa;
    local_78 = uVar17;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    uVar16 = local_68;
    pcVar25 = local_70;
    Var6 = CONCAT28(local_68,local_70);
    cVar31 = __mulxf3(pcVar23,pcVar24);
    local_78 = uVar16 ^ 0x8000;
    local_90 = pcVar26;
    local_88 = uVar21;
    local_80 = pcVar25;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_90 = local_70;
    local_88 = local_68;
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar29.mantissa;
    local_78 = uVar17;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_78 = local_68 ^ 0x8000;
    local_88 = cVar31.exponent;
    local_80 = local_70;
    local_90 = (compiler_rt_f80__struct_2_Abi *)cVar31.mantissa;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    Var3 = CONCAT28(local_68,local_70);
    local_90 = pcVar25;
    local_78 = local_68 ^ 0x8000;
    local_88 = uVar16;
    local_80 = local_70;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    *(compiler_rt_f80__struct_2_Abi **)*param_2 = local_70;
    *(ulonglong *)((longlong)*param_2 + 8) = (ulonglong)local_68;
  }
  pcVar26 = (compiler_rt_f80__struct_2_Abi *)Var6;
  local_88 = (ushort)((unkuint10)Var6 >> 0x40);
LAB_140009cc4:
  local_78 = local_68 ^ 0x8000;
  local_90 = pcVar26;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  local_90 = local_70;
  local_78 = (ushort)((unkuint10)Var3 >> 0x40) ^ 0x8000;
  local_88 = local_68;
  local_80 = (compiler_rt_f80__struct_2_Abi *)Var3;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  *(compiler_rt_f80__struct_2_Abi **)(*param_2 + 1) = local_70;
  *(ulonglong *)((longlong)*param_2 + 0x18) = (ulonglong)local_68;
  return local_dc;
}

