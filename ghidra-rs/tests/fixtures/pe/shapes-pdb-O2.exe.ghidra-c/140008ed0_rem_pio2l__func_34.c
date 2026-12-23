
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int __cdecl rem_pio2l__func_34(float10 *param_1,float10 (*param_2) [2])

{
  longlong lVar1;
  undefined2 uVar2;
  byte bVar3;
  ushort uVar4;
  uint uVar5;
  int iVar6;
  byte bVar7;
  uint uVar8;
  int iVar9;
  ulonglong uVar10;
  uint uVar11;
  longlong lVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ushort in_FPUControlWord;
  float10 fVar15;
  float10 fVar16;
  float10 fVar17;
  float10 fVar18;
  float10 fVar19;
  double dVar20;
  __f64 local_118;
  ushort uStack_100;
  ushort uStack_f0;
  __const_f64 local_e8;
  double local_d8;
  undefined1 local_b8 [16];
  undefined1 local_a8 [16];
  ulonglong local_98;
  undefined2 uStack_90;
  ulonglong local_88;
  short sStack_80;
  ulonglong local_78;
  short sStack_70;
  longlong local_68;
  undefined2 uStack_60;
  ulonglong local_58;
  undefined2 uStack_50;
  int local_40;
  int local_3c;
  int local_38;
  int local_34;
  ushort local_2a;
  ushort local_28;
  
  fVar18 = *param_1;
  local_b8._8_2_ = SUB102((unkuint10)fVar18 >> 0x40,0);
  uVar2 = local_b8._8_2_;
  uVar11 = (ushort)local_b8._8_2_ & 0x7fff;
  local_b8._0_8_ = SUB108(fVar18,0);
  if (!(0x4017 < (ulonglong)uVar11 &&
       (ulonglong)((local_b8._0_8_ & 0xffff000000000000) < 0xc90f000000000000) <=
       (ulonglong)uVar11 - 0x4018)) {
    fVar15 = _DAT_14002a710 * fVar18 + (float10)1.3835058e+19 + (float10)-1.3835058e+19;
    uVar5 = (int)ROUND(fVar15) & 0x7fffffff;
    fVar16 = fVar15 * (float10)-1.5707963267959713 + fVar18;
    fVar17 = _DAT_14002a730 * fVar15;
    if (fVar16 - fVar17 < _DAT_14002a740) {
      fVar15 = -(float10)1 + fVar15;
      fVar16 = fVar15 * (float10)-1.5707963267959713;
      uVar5 = uVar5 - 1;
    }
    else {
      if (fVar16 - fVar17 <= _DAT_14002a750) goto LAB_140008fa7;
      fVar15 = (float10)1 + fVar15;
      fVar16 = fVar15 * (float10)-1.5707963267959713;
      uVar5 = uVar5 + 1;
    }
    fVar16 = fVar16 + fVar18;
    fVar17 = _DAT_14002a730 * fVar15;
LAB_140008fa7:
    fVar18 = fVar16 - fVar17;
    (*param_2)[0] = fVar18;
    uStack_100 = (ushort)((unkuint10)fVar18 >> 0x40);
    if (0x16 < (int)(uVar11 - (uStack_100 & 0x7fff))) {
      fVar19 = fVar16 - fVar15 * (float10)-1.074634655497831e-12;
      fVar17 = _DAT_14002a770 * fVar15 -
               ((fVar16 - fVar19) - fVar15 * (float10)-1.074634655497831e-12);
      fVar18 = fVar19 - fVar17;
      (*param_2)[0] = fVar18;
      uStack_f0 = (ushort)((unkuint10)fVar18 >> 0x40);
      fVar16 = fVar19;
      if (0x3d < (int)(uVar11 - (uStack_f0 & 0x7fff))) {
        fVar16 = fVar19 - fVar15 * (float10)6.368317163513703e-25;
        fVar17 = _DAT_14002a790 * fVar15 -
                 ((fVar19 - fVar16) - fVar15 * (float10)6.368317163513703e-25);
        fVar18 = fVar16 - fVar17;
        (*param_2)[0] = fVar18;
      }
    }
    (*param_2)[1] = (fVar16 - fVar18) - fVar17;
                    /* WARNING: Read-only address (ram,0x00014002a710) is written */
                    /* WARNING: Read-only address (ram,0x00014002a730) is written */
                    /* WARNING: Read-only address (ram,0x00014002a740) is written */
                    /* WARNING: Read-only address (ram,0x00014002a750) is written */
                    /* WARNING: Read-only address (ram,0x00014002a770) is written */
                    /* WARNING: Read-only address (ram,0x00014002a790) is written */
    return uVar5;
  }
  if (uVar11 == 0x7fff) {
    (*param_2)[0] = fVar18 - fVar18;
    (*param_2)[1] = fVar18 - fVar18;
    return 0;
  }
  fVar15 = ABS(fVar18);
  local_a8._8_2_ = SUB102((unkuint10)fVar15 >> 0x40,0);
  uVar14 = (ulonglong)(ushort)local_a8._8_2_;
  local_a8._0_8_ = SUB108(fVar15,0);
  uVar5 = (uint)(ushort)local_a8._8_2_;
  fVar16 = fVar15;
  if (uVar14 == 0x7fff) {
    iVar9 = (0x8000000000000000 < (ulonglong)local_a8._0_8_) + 0x7fffffff;
LAB_1400090e9:
    if (NAN(fVar18) ||
        0x7ffe < uVar14 &&
        (ulonglong)((ulonglong)local_a8._0_8_ < 0x8000000000000000) <= uVar14 - 0x7fff)
    goto LAB_14000928c;
    uVar8 = 0x17 - iVar9;
    iVar9 = iVar9 + -0x17;
    if (uVar14 == 0) {
      uVar4 = local_a8._8_2_ << 1 | (ushort)((unkuint10)fVar15 >> 0x30) >> 0xf;
      uVar10 = local_a8._0_8_ * 2;
      goto LAB_140009168;
    }
  }
  else {
    if (local_a8._8_2_ != 0) {
      iVar9 = (ushort)local_a8._8_2_ - 0x3fff;
      goto LAB_1400090e9;
    }
    if (local_a8._0_8_ != 0) {
      uVar10 = (ulonglong)local_a8._0_8_ >> 0x10;
      lVar12 = 0x3f;
      if (uVar10 != 0) {
        for (; uVar10 >> lVar12 == 0; lVar12 = lVar12 + -1) {
        }
      }
      lVar1 = 0x3f;
      if (local_a8._0_8_ << 0x30 != 0) {
        for (; (ulonglong)(local_a8._0_8_ << 0x30) >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      uVar8 = (uint)lVar1 ^ 0x3f | 0x40;
      if (uVar10 != 0) {
        uVar8 = (uint)lVar12 ^ 0x3f;
      }
      iVar9 = -0x3fee - uVar8;
      goto LAB_1400090e9;
    }
    if (NAN(fVar18)) goto LAB_14000928c;
    uVar8 = 0x80000017;
    iVar9 = 0x7fffffe9;
    uVar10 = 0;
    uVar4 = 0;
LAB_140009168:
    lVar12 = 0x3f;
    if (uVar10 != 0) {
      for (; uVar10 >> lVar12 == 0; lVar12 = lVar12 + -1) {
      }
    }
    lVar1 = 0x3f;
    if (uVar4 != 0) {
      for (; uVar4 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    uVar5 = (uint)lVar1 ^ 0x3f;
    if (uVar4 == 0) {
      uVar5 = ((uint)lVar12 ^ 0x3f) + 0x40;
    }
    uVar5 = 0x40 - uVar5;
  }
  if ((int)uVar8 < 0) {
    if ((int)-uVar5 < (int)uVar8) {
      local_88 = local_a8._0_8_;
      sStack_80 = local_a8._8_2_ - (short)iVar9;
      fVar16 = (float10)CONCAT28(sStack_80,local_a8._0_8_);
    }
    else {
      fVar16 = (float10)0;
      if ((int)(-0x40 - uVar5) <= (int)uVar8) {
        iVar6 = 1 - (uVar8 + uVar5);
        if (iVar9 < iVar6) {
          iVar6 = iVar9;
        }
        bVar7 = 0;
        for (uVar14 = uVar14 | 0x10000; (uVar14 & 1) == 0; uVar14 = uVar14 >> 1 | 0x8000000000000000
            ) {
          bVar7 = bVar7 + 1;
        }
        bVar7 = bVar7 | 0x40;
        lVar12 = 0;
        if (local_a8._0_8_ != 0) {
          for (; ((ulonglong)local_a8._0_8_ >> lVar12 & 1) == 0; lVar12 = lVar12 + 1) {
          }
        }
        if (local_a8._0_8_ != 0) {
          bVar7 = (byte)lVar12;
        }
        bVar3 = (char)iVar6 - 1;
        uVar14 = (ulonglong)local_a8._0_8_ >> (bVar3 & 0x3f) | 0L << 0x40 - (bVar3 & 0x3f);
        if ((bVar3 & 0x40) != 0) {
          uVar14 = 0;
        }
        local_98 = ~(ulonglong)((bVar3 & 0x7f) == bVar7) &
                   (-(ulonglong)(uVar14 + 1 == 0) << 0x3f | uVar14 + 1 >> 1);
        uStack_90 = 0;
        fVar16 = (float10)(unkuint10)local_98;
      }
    }
  }
  else {
    fVar16 = (float10)INFINITY;
    if ((int)uVar8 <= (int)(0x7ffe - uVar5)) {
      iVar9 = uVar5 + uVar8;
      if (iVar9 == 0 || SCARRY4(uVar5,uVar8) != iVar9 < 0) {
        bVar7 = (byte)uVar8 & 0x3f;
        uVar13 = local_a8._0_8_ << ((byte)uVar8 & 0x3f);
        uVar10 = uVar13;
        local_58 = 0;
        if ((uVar8 & 0x40) == 0) {
          uVar10 = uVar14 << bVar7 | (ulonglong)local_a8._0_8_ >> 0x40 - bVar7;
          local_58 = uVar13;
        }
        uStack_50 = (undefined2)uVar10;
        fVar16 = (float10)CONCAT28(uStack_50,local_58);
      }
      else if ((int)uVar5 < 1) {
        bVar7 = 1 - (char)uVar5;
        local_68 = 0;
        if ((bVar7 & 0x40) == 0) {
          local_68 = local_a8._0_8_ << (bVar7 & 0x3f);
        }
        uStack_60 = (undefined2)iVar9;
        fVar16 = (float10)CONCAT28(uStack_60,local_68);
      }
      else {
        local_78 = local_a8._0_8_;
        sStack_70 = (short)uVar8 + local_a8._8_2_;
        fVar16 = (float10)CONCAT28(sStack_70,local_a8._0_8_);
      }
    }
  }
LAB_14000928c:
  local_2a = in_FPUControlWord | 0xc00;
  local_38 = (int)ROUND(fVar16);
  local_e8.ptr = (double *)(double)local_38;
  fVar16 = (fVar16 - (float10)local_38) * (float10)16777216.0;
  local_28 = in_FPUControlWord | 0xc00;
  local_40 = (int)ROUND(fVar16);
  local_e8.len = (ulong64)(double)local_40;
  local_d8 = (double)((fVar16 - (float10)local_40) * (float10)16777216.0);
  lVar12 = 2;
  do {
    lVar1 = lVar12 * 8;
    lVar12 = lVar12 + -1;
  } while (*(double *)(local_b8 + lVar1 + -0x30) == 0.0);
  local_b8._0_10_ = fVar18;
  local_a8._0_10_ = fVar15;
  local_3c = local_40;
  local_34 = local_38;
  iVar9 = rem_pio2_large(&local_e8,&local_118,uVar11 - 0x4016,(int)lVar12 + 2,2);
  dVar20 = (double)local_118.len -
           (((double)local_118.len + (double)local_118.ptr) - (double)local_118.ptr);
  fVar18 = (float10)((double)local_118.len + (double)local_118.ptr);
  if ((short)uVar2 < 0) {
    (*param_2)[0] = -fVar18;
    (*param_2)[1] = -(float10)dVar20;
    return -iVar9;
  }
  (*param_2)[0] = fVar18;
  (*param_2)[1] = (float10)dVar20;
  return iVar9;
}

