
uint FUN_180009424(ulonglong *param_1,ulonglong *param_2)

{
  undefined2 uVar1;
  double *pdVar2;
  unkbyte10 Var3;
  undefined1 auVar4 [12];
  undefined1 auVar5 [12];
  undefined1 auVar6 [12];
  undefined1 auVar7 [12];
  unkbyte10 Var8;
  unkbyte10 Var9;
  unkbyte10 Var10;
  unkbyte10 Var11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  longlong lVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ushort uVar20;
  ushort uVar21;
  uint uVar22;
  ushort uVar23;
  double dVar24;
  double dVar25;
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  uint local_dc;
  ulonglong local_d8;
  undefined2 local_d0;
  ulonglong local_c8;
  short local_c0;
  double local_b8 [2];
  ulonglong local_a8;
  double local_a0;
  double dStack_98;
  ulonglong local_90;
  ushort local_88;
  ulonglong local_80;
  ushort local_78;
  ulonglong local_70;
  ushort local_68;
  
  local_d8 = *param_1;
  uVar21 = (ushort)param_1[1];
  uVar12 = uVar21 & 0x7fff;
  if (0x4018c90e < ((uint)(ushort)(local_d8 >> 0x30) | (uVar21 & 0x7fff) << 0x10)) {
    if (uVar12 == 0x7fff) {
      local_88 = (ushort)param_1[1];
      local_78 = local_88 ^ 0x8000;
      local_90 = local_d8;
      local_80 = local_d8;
      FUN_18001b578(&local_70,&local_90,&local_80);
      *param_2 = local_70;
      param_2[1] = (ulonglong)local_68;
      param_2[3] = param_2[1];
      param_2[2] = *param_2;
      return 0;
    }
    uVar15 = (ulonglong)uVar21 & 0x7fff;
    iVar14 = (int)uVar15;
    local_d0 = (undefined2)uVar12;
    if (iVar14 == 0x7fff) {
      iVar14 = -0x80000000;
      if (0xffffffffffff8000 < ~uVar15 ||
          CARRY8(~uVar15 + 0x7fff,(ulonglong)(local_d8 < 0x8000000000000001))) {
        iVar14 = 0x7fffffff;
      }
    }
    else if (iVar14 == 0) {
      if (local_d8 == 0 && (uVar21 & 0x7fff) == 0) {
        iVar14 = -0x80000000;
      }
      else {
        uVar15 = local_d8 >> 0x10 | uVar15 << 0x30;
        iVar14 = (int)LZCOUNT(uVar15);
        if (uVar15 == 0) {
          iVar14 = (int)LZCOUNT(local_d8 << 0x30) + 0x40;
        }
        iVar14 = -0x3fee - iVar14;
      }
    }
    else {
      iVar14 = iVar14 + -0x3fff;
    }
    FUN_18000a3bc(&local_c8,&local_d8,0x17 - iVar14);
    uVar13 = (int)local_c0 & 0x7fff;
    if (uVar13 < 0x3fff) {
      uVar22 = 0;
    }
    else if (uVar13 < 0x401e) {
      uVar22 = 0x3e - (int)local_c0;
      uVar13 = 0;
      if ((uVar22 & 0x40) == 0) {
        uVar13 = (uint)(local_c8 >> ((ulonglong)(uVar22 & 0x7f) & 0x3f));
      }
      uVar22 = -uVar13;
      if (-1 < local_c0) {
        uVar22 = uVar13;
      }
    }
    else {
      uVar22 = (int)local_c0 >> 0xf ^ 0x7fffffff;
    }
    local_b8[0] = (double)(int)uVar22;
    dVar24 = ABS(local_b8[0]);
    if ((longlong)dVar24 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
      uVar23 = (ushort)((ulonglong)dVar24 >> 0x34) + 0x3c00;
      local_80 = (longlong)local_b8[0] << 0xb | 0x8000000000000000;
    }
    else if ((ulonglong)dVar24 >> 0x34 < 0x7ff) {
      if (dVar24 == 0.0) {
        uVar23 = 0;
        local_80 = 0;
      }
      else {
        uVar13 = (int)LZCOUNT(dVar24) + 0x75U & 0x7f;
        local_80 = (longlong)dVar24 << ((ulonglong)(uVar13 + 0xb) & 0x3f) | 0x8000000000000000;
        uVar23 = (ushort)((ulonglong)dVar24 >> ((ulonglong)(0x34 - uVar13) & 0x3f)) ^ 1 |
                 0x3c01U - (short)uVar13;
      }
    }
    else {
      uVar23 = 0x7fff;
      local_80 = (longlong)local_b8[0] << 0xb | 0x8000000000000000;
    }
    local_90 = local_c8;
    uVar20 = 0;
    if (0x7fffffff < uVar22) {
      uVar20 = 0x8000;
    }
    local_88 = local_c0;
    local_78 = (uVar23 | uVar20) ^ 0x8000;
    FUN_18001b578(&local_70,&local_90,&local_80);
    auVar26 = FUN_18001a868(local_70,(uint)local_68,0x8000000000000000,0x4017);
    local_90 = auVar26._0_8_;
    uVar13 = auVar26._8_4_ & 0x7fff;
    local_88 = auVar26._8_2_;
    iVar14 = (int)(short)local_88;
    uVar22 = 0;
    if (0x3ffe < uVar13) {
      if (uVar13 < 0x401e) {
        uVar13 = 0;
        if ((0x3eU - iVar14 & 0x40) == 0) {
          uVar13 = (uint)(local_90 >> ((ulonglong)(0x3eU - iVar14 & 0x7f) & 0x3f));
        }
        uVar22 = -uVar13;
        if (-1 < iVar14) {
          uVar22 = uVar13;
        }
      }
      else {
        uVar22 = iVar14 >> 0xf ^ 0x7fffffff;
      }
    }
    local_b8[1] = (double)(int)uVar22;
    dVar24 = ABS(local_b8[1]);
    if ((longlong)dVar24 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
      uVar23 = (ushort)((ulonglong)dVar24 >> 0x34) + 0x3c00;
      local_80 = (longlong)local_b8[1] << 0xb | 0x8000000000000000;
    }
    else if ((ulonglong)dVar24 >> 0x34 < 0x7ff) {
      if (dVar24 == 0.0) {
        uVar23 = 0;
        local_80 = 0;
      }
      else {
        uVar13 = (int)LZCOUNT(dVar24) + 0x75U & 0x7f;
        local_80 = (longlong)dVar24 << ((ulonglong)(uVar13 + 0xb) & 0x3f) | 0x8000000000000000;
        uVar23 = (ushort)((ulonglong)dVar24 >> ((ulonglong)(0x34 - uVar13) & 0x3f)) ^ 1 |
                 0x3c01U - (short)uVar13;
      }
    }
    else {
      uVar23 = 0x7fff;
      local_80 = (longlong)local_b8[1] << 0xb | 0x8000000000000000;
    }
    uVar20 = 0;
    if (0x7fffffff < uVar22) {
      uVar20 = 0x8000;
    }
    local_78 = (uVar23 | uVar20) ^ 0x8000;
    FUN_18001b578(&local_70,&local_90,&local_80);
    auVar26 = FUN_18001a868(local_70,(uint)local_68,0x8000000000000000,0x4017);
    uVar15 = auVar26._0_8_;
    uVar13 = auVar26._8_4_ & 0x7fff;
    uVar18 = uVar15 & 0x7fffffffffffffff;
    if ((uVar13 - 0x3c01 & 0xffff) < (uVar13 - 0x43ff & 0xffff)) {
      uVar16 = uVar18 >> 0xb | auVar26._8_8_ << 0x34;
      if ((uVar15 & 0x7ff) < 0x401) {
        uVar16 = uVar16 + 0x4000000000000000;
        if ((uVar15 & 0x7ff) == 0x400) {
          uVar16 = uVar16 + (uVar18 >> 0xb & 1);
        }
      }
      else {
        uVar16 = uVar16 + 0x4000000000000001;
      }
    }
    else if ((uVar13 == 0x7fff) && (uVar18 != 0)) {
      uVar16 = uVar15 >> 0xb | 0x7ff8000000000000;
    }
    else if (uVar13 < 0x43ff) {
      if (uVar13 < 0x3bc1) {
        uVar16 = 0;
      }
      else {
        uVar15 = (ulonglong)-auVar26._8_4_;
        uVar19 = uVar18 >> (uVar15 & 0x3f);
        uVar15 = uVar19 & 0x7ff | (ulonglong)(uVar18 << (uVar15 & 0x3f) != 0);
        uVar16 = uVar19 >> 0xb;
        if (uVar15 < 0x401) {
          if (uVar15 == 0x400) {
            uVar16 = (uVar19 >> 0xb & 1) + uVar16;
          }
        }
        else {
          uVar16 = uVar16 + 1;
        }
      }
    }
    else {
      uVar16 = 0x7ff0000000000000;
    }
    local_a8 = uVar16 | (auVar26._8_8_ >> 0xf) << 0x3f;
    lVar17 = 2;
    do {
      pdVar2 = local_b8 + lVar17;
      lVar17 = lVar17 + -1;
    } while (*pdVar2 == 0.0);
    uVar12 = FUN_180008130(local_b8,&local_a0,uVar12 - 0x4016,(int)lVar17 + 2,2);
    dVar25 = dStack_98 + local_a0;
    dVar24 = ABS(dVar25);
    dStack_98 = dStack_98 - (dVar25 - local_a0);
    uVar15 = (longlong)dVar24 + 0xfff0000000000000U >> 0x35;
    if ((short)uVar21 < 0) {
      if (uVar15 < 0x3ff) {
        uVar21 = (ushort)((ulonglong)dVar24 >> 0x34) + 0x3c00;
        uVar15 = (longlong)dVar25 << 0xb | 0x8000000000000000;
      }
      else if ((ulonglong)dVar24 >> 0x34 < 0x7ff) {
        if (dVar24 == 0.0) {
          uVar15 = 0;
          uVar21 = 0;
        }
        else {
          uVar13 = (int)LZCOUNT(dVar24) + 0x75U & 0x7f;
          uVar15 = (longlong)dVar24 << ((ulonglong)(uVar13 + 0xb) & 0x3f) | 0x8000000000000000;
          uVar21 = (ushort)((ulonglong)dVar24 >> ((ulonglong)(0x34 - uVar13) & 0x3f)) ^ 1 |
                   0x3c01U - (short)uVar13;
        }
      }
      else {
        uVar21 = 0x7fff;
        uVar15 = (longlong)dVar25 << 0xb | 0x8000000000000000;
      }
      *param_2 = uVar15;
      dVar24 = ABS(dStack_98);
      uVar23 = 0;
      if (0x7fffffffffffffff < (ulonglong)dVar25) {
        uVar23 = 0x8000;
      }
      *(ushort *)(param_2 + 1) = (uVar21 | uVar23) ^ 0x8000;
      if ((longlong)dVar24 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
        uVar21 = (ushort)((ulonglong)dVar24 >> 0x34) + 0x3c00;
        uVar15 = (longlong)dStack_98 << 0xb | 0x8000000000000000;
      }
      else if ((ulonglong)dVar24 >> 0x34 < 0x7ff) {
        if (dVar24 == 0.0) {
          uVar21 = 0;
          uVar15 = 0;
        }
        else {
          uVar13 = (int)LZCOUNT(dVar24) + 0x75U & 0x7f;
          uVar15 = (longlong)dVar24 << ((ulonglong)(uVar13 + 0xb) & 0x3f) | 0x8000000000000000;
          uVar21 = (ushort)((ulonglong)dVar24 >> ((ulonglong)(0x34 - uVar13) & 0x3f)) ^ 1 |
                   0x3c01U - (short)uVar13;
        }
      }
      else {
        uVar21 = 0x7fff;
        uVar15 = (longlong)dStack_98 << 0xb | 0x8000000000000000;
      }
      param_2[2] = uVar15;
      uVar23 = 0;
      if (0x7fffffffffffffff < (ulonglong)dStack_98) {
        uVar23 = 0x8000;
      }
      *(ushort *)(param_2 + 3) = (uVar21 | uVar23) ^ 0x8000;
      return -uVar12;
    }
    if (uVar15 < 0x3ff) {
      uVar13 = (uint)((ulonglong)dVar24 >> 0x34) + 0x3c00;
      uVar15 = (longlong)dVar25 << 0xb | 0x8000000000000000;
    }
    else if ((ulonglong)dVar24 >> 0x34 < 0x7ff) {
      if (dVar24 == 0.0) {
        uVar13 = 0;
        uVar15 = 0;
      }
      else {
        uVar13 = (int)LZCOUNT(dVar24) + 0x75U & 0x7f;
        uVar15 = (longlong)dVar24 << ((ulonglong)(uVar13 + 0xb) & 0x3f) | 0x8000000000000000;
        uVar13 = (uint)((ulonglong)dVar24 >> ((ulonglong)(0x34 - uVar13) & 0x3f)) ^ 1 |
                 0x3c01 - uVar13;
      }
    }
    else {
      uVar13 = 0x7fff;
      uVar15 = (longlong)dVar25 << 0xb | 0x8000000000000000;
    }
    dVar24 = ABS(dStack_98);
    uVar22 = 0;
    if (0x7fffffffffffffff < (ulonglong)dVar25) {
      uVar22 = 0xffff8000;
    }
    *param_2 = uVar15;
    param_2[1] = (ulonglong)(uVar13 | uVar22) & 0xffff;
    if ((longlong)dVar24 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
      uVar13 = (uint)((ulonglong)dVar24 >> 0x34) + 0x3c00;
      uVar15 = (longlong)dStack_98 << 0xb | 0x8000000000000000;
    }
    else if ((ulonglong)dVar24 >> 0x34 < 0x7ff) {
      if (dVar24 == 0.0) {
        uVar15 = 0;
        uVar13 = 0;
      }
      else {
        uVar13 = (int)LZCOUNT(dVar24) + 0x75U & 0x7f;
        uVar15 = (longlong)dVar24 << ((ulonglong)(uVar13 + 0xb) & 0x3f) | 0x8000000000000000;
        uVar13 = (uint)((ulonglong)dVar24 >> ((ulonglong)(0x34 - uVar13) & 0x3f)) ^ 1 |
                 0x3c01 - uVar13;
      }
    }
    else {
      uVar13 = 0x7fff;
      uVar15 = (longlong)dStack_98 << 0xb | 0x8000000000000000;
    }
    uVar22 = 0;
    if (0x7fffffffffffffff < (ulonglong)dStack_98) {
      uVar22 = 0xffff8000;
    }
    param_2[2] = uVar15;
    param_2[3] = (ulonglong)(uVar13 | uVar22) & 0xffff;
    return uVar12;
  }
  auVar26 = FUN_18001a868(local_d8,(uint)param_1[1],0xa2f9836e4e44152a,0x3ffe);
  local_90 = auVar26._0_8_;
  local_88 = auVar26._8_2_;
  local_80 = 0xc000000000000000;
  local_78 = 0x403e;
  FUN_18001b578(&local_70,&local_90,&local_80);
  local_80 = 0xc000000000000000;
  local_90 = local_70;
  local_88 = local_68;
  local_78 = 0xc03e;
  FUN_18001b578(&local_70,&local_90,&local_80);
  uVar21 = local_68;
  uVar15 = local_70;
  auVar7._8_2_ = local_68;
  auVar7._0_8_ = local_70;
  auVar6._8_2_ = local_68;
  auVar6._0_8_ = local_70;
  auVar5._8_2_ = local_68;
  auVar5._0_8_ = local_70;
  auVar4._8_2_ = local_68;
  auVar4._0_8_ = local_70;
  auVar7._10_2_ = 0;
  auVar6._10_2_ = 0;
  auVar5._10_2_ = 0;
  auVar4._10_2_ = 0;
  if ((local_68 & 0x7fff) < 0x3fff) {
    local_dc = 0;
  }
  else {
    iVar14 = (int)(short)local_68;
    if ((local_68 & 0x7fff) < 0x401e) {
      uVar13 = 0;
      if ((0x3eU - iVar14 & 0x40) == 0) {
        uVar13 = (uint)(local_70 >> ((ulonglong)(0x3eU - iVar14 & 0x7f) & 0x3f));
      }
      local_dc = -uVar13;
      if (-1 < iVar14) {
        local_dc = uVar13;
      }
    }
    else {
      local_dc = iVar14 >> 0xf ^ 0x7fffffff;
    }
  }
  local_dc = local_dc & 0x7fffffff;
  auVar26 = FUN_18001a868(local_70,(uint)local_68,0xc90fdaa222000000,0x3fff);
  local_80 = auVar26._0_8_;
  local_90 = *param_1;
  local_78 = auVar26._8_2_ ^ 0x8000;
  local_88 = (ushort)param_1[1];
  FUN_18001b578(&local_70,&local_90,&local_80);
  uVar20 = local_68;
  uVar18 = local_70;
  Var11 = CONCAT28(local_68,local_70);
  Var10 = CONCAT28(local_68,local_70);
  Var9 = CONCAT28(local_68,local_70);
  Var8 = CONCAT28(local_68,local_70);
  auVar26 = FUN_18001a868(uVar15,(uint)uVar21,0x973dcb3b399d747f,0xbfd7);
  Var3 = auVar26._0_10_;
  uVar23 = auVar26._8_2_ ^ 0x8000;
  local_90 = uVar18;
  local_88 = uVar20;
  local_80 = auVar26._0_8_;
  local_78 = uVar23;
  FUN_18001b578(&local_70,&local_90,&local_80);
  if ((((local_68 ^ 0xffff) & 0x7fff) == 0) && (local_70 != 0x8000000000000000)) {
LAB_180009694:
    local_90 = uVar18;
    local_88 = uVar20;
    local_80 = auVar26._0_8_;
    local_78 = uVar23;
    FUN_18001b578(&local_70,&local_90,&local_80);
    if (((local_68 ^ 0xffff) & 0x7fff) == 0) {
      if (local_70 == 0x8000000000000000) goto LAB_1800096d4;
    }
    else {
LAB_1800096d4:
      auVar4 = auVar5;
      Var8 = Var9;
      if (-1 < (short)local_68) {
        auVar4 = auVar6;
        Var8 = Var10;
        if (local_70 != 0xc90fdaa22168c235 || local_68 != 0x3ffe) {
          auVar4 = auVar7;
          Var8 = Var11;
          if (0x3ffe < (ulonglong)local_68 ||
              CARRY8((ulonglong)local_68 - 0x3fff,(ulonglong)(0xc90fdaa22168c234 < local_70))) {
            local_dc = local_dc + 1;
            auVar26 = FUN_18001be2c(uVar15,uVar21,0x8000000000000000,0x3fff);
            auVar4 = auVar26._0_12_;
            goto LAB_180009798;
          }
        }
      }
    }
  }
  else {
    if ((-1 < (short)local_68) ||
       ((local_70 == 0xc90fdaa22168c235 && local_68 == 0xbffe ||
        (0xffffffffffff4001 < ~(ulonglong)local_68 ||
         CARRY8(~(ulonglong)local_68 + 0xbffe,(ulonglong)(local_70 < 0xc90fdaa22168c235))))))
    goto LAB_180009694;
    local_dc = local_dc - 1;
    auVar26 = FUN_18001b520(uVar15,uVar21,0x8000000000000000,0x3fff);
    auVar4 = auVar26._0_12_;
LAB_180009798:
    auVar26 = FUN_18001a868(auVar4._0_8_,auVar4._8_4_,0xc90fdaa222000000,0x3fff);
    auVar26 = FUN_18001b520(*param_1,(short)param_1[1],auVar26._0_8_,auVar26._8_2_);
    Var8 = auVar26._0_10_;
    auVar26 = FUN_18001a868(auVar4._0_8_,auVar4._8_4_,0x973dcb3b399d747f,0xbfd7);
    Var3 = auVar26._0_10_;
  }
  uVar18 = (ulonglong)Var8;
  uVar15 = auVar4._0_8_;
  local_80 = (ulonglong)Var3;
  local_78 = (ushort)((unkuint10)Var3 >> 0x40) ^ 0x8000;
  uVar1 = (undefined2)((unkuint10)Var8 >> 0x40);
  local_90 = uVar18;
  local_88 = uVar1;
  FUN_18001b578(&local_70,&local_90,&local_80);
  *param_2 = local_70;
  param_2[1] = (ulonglong)local_68;
  if (0x16 < (int)(uVar12 - (local_68 & 0x7fff))) {
    uVar13 = auVar4._8_4_;
    auVar26 = FUN_18001a868(uVar15,uVar13,0x973dcb3b3a000000,0xbfd7);
    uVar21 = auVar26._8_2_ ^ 0x8000;
    local_90 = uVar18;
    local_88 = uVar1;
    local_80 = auVar26._0_8_;
    local_78 = uVar21;
    FUN_18001b578(&local_70,&local_90,&local_80);
    uVar23 = local_68;
    uVar16 = local_70;
    auVar27 = FUN_18001a868(uVar15,uVar13,0xc51701b839a25205,0x3fae);
    local_78 = uVar23 ^ 0x8000;
    local_80 = uVar16;
    local_90 = uVar18;
    local_88 = uVar1;
    FUN_18001b578(&local_70,&local_90,&local_80);
    local_90 = local_70;
    local_88 = local_68;
    local_80 = auVar26._0_8_;
    local_78 = uVar21;
    FUN_18001b578(&local_70,&local_90,&local_80);
    local_78 = local_68 ^ 0x8000;
    local_88 = auVar27._8_2_;
    local_80 = local_70;
    local_90 = auVar27._0_8_;
    FUN_18001b578(&local_70,&local_90,&local_80);
    Var3 = CONCAT28(local_68,local_70);
    local_90 = uVar16;
    local_78 = local_68 ^ 0x8000;
    local_88 = uVar23;
    local_80 = local_70;
    FUN_18001b578(&local_70,&local_90,&local_80);
    *param_2 = local_70;
    param_2[1] = (ulonglong)local_68;
    if ((int)(uVar12 - (local_68 & 0x7fff)) < 0x3e) {
      local_88 = uVar23;
      goto LAB_180009ab4;
    }
    auVar26 = FUN_18001a868(uVar15,uVar13,0xc51701b83a000000,0x3fae);
    uVar21 = auVar26._8_2_ ^ 0x8000;
    local_90 = uVar16;
    local_88 = uVar23;
    local_80 = auVar26._0_8_;
    local_78 = uVar21;
    FUN_18001b578(&local_70,&local_90,&local_80);
    uVar20 = local_68;
    uVar18 = local_70;
    Var8 = CONCAT28(local_68,local_70);
    auVar27 = FUN_18001a868(uVar15,uVar13,0xbb5bf6c7ddd660ce,0xbf85);
    local_78 = uVar20 ^ 0x8000;
    local_90 = uVar16;
    local_88 = uVar23;
    local_80 = uVar18;
    FUN_18001b578(&local_70,&local_90,&local_80);
    local_90 = local_70;
    local_88 = local_68;
    local_80 = auVar26._0_8_;
    local_78 = uVar21;
    FUN_18001b578(&local_70,&local_90,&local_80);
    local_78 = local_68 ^ 0x8000;
    local_88 = auVar27._8_2_;
    local_80 = local_70;
    local_90 = auVar27._0_8_;
    FUN_18001b578(&local_70,&local_90,&local_80);
    Var3 = CONCAT28(local_68,local_70);
    local_90 = uVar18;
    local_78 = local_68 ^ 0x8000;
    local_88 = uVar20;
    local_80 = local_70;
    FUN_18001b578(&local_70,&local_90,&local_80);
    *param_2 = local_70;
    param_2[1] = (ulonglong)local_68;
  }
  uVar16 = (ulonglong)Var8;
  local_88 = (ushort)((unkuint10)Var8 >> 0x40);
LAB_180009ab4:
  local_78 = local_68 ^ 0x8000;
  local_90 = uVar16;
  FUN_18001b578(&local_70,&local_90,&local_80);
  local_90 = local_70;
  local_78 = (ushort)((unkuint10)Var3 >> 0x40) ^ 0x8000;
  local_88 = local_68;
  local_80 = (ulonglong)Var3;
  FUN_18001b578(&local_70,&local_90,&local_80);
  param_2[2] = local_70;
  param_2[3] = (ulonglong)local_68;
  return local_dc;
}

