
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint FUN_140008400(float10 *param_1,float10 *param_2)

{
  double *pdVar1;
  longlong lVar2;
  undefined2 uVar3;
  byte bVar4;
  ushort uVar5;
  uint uVar6;
  int iVar7;
  byte bVar8;
  uint uVar9;
  int iVar10;
  ulonglong uVar11;
  uint uVar12;
  longlong lVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ushort in_FPUControlWord;
  float10 fVar16;
  float10 fVar17;
  float10 fVar18;
  float10 fVar19;
  float10 fVar20;
  double dVar21;
  double local_118;
  double local_110;
  ushort uStack_100;
  ushort uStack_f0;
  double local_e8 [6];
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
  
  fVar19 = *param_1;
  local_b8._8_2_ = SUB102((unkuint10)fVar19 >> 0x40,0);
  uVar3 = local_b8._8_2_;
  uVar12 = (ushort)local_b8._8_2_ & 0x7fff;
  local_b8._0_8_ = SUB108(fVar19,0);
  if (!(0x4017 < (ulonglong)uVar12 &&
       (ulonglong)((local_b8._0_8_ & 0xffff000000000000) < 0xc90f000000000000) <=
       (ulonglong)uVar12 - 0x4018)) {
    fVar16 = _DAT_14002a5c0 * fVar19 + (float10)1.3835058e+19 + (float10)-1.3835058e+19;
    uVar6 = (int)ROUND(fVar16) & 0x7fffffff;
    fVar17 = fVar16 * (float10)-1.5707963267959713 + fVar19;
    fVar18 = _DAT_14002a5e0 * fVar16;
    if (fVar17 - fVar18 < _DAT_14002a5f0) {
      fVar16 = -(float10)1 + fVar16;
      fVar17 = fVar16 * (float10)-1.5707963267959713;
      uVar6 = uVar6 - 1;
    }
    else {
      if (fVar17 - fVar18 <= _DAT_14002a600) goto LAB_1400084d7;
      fVar16 = (float10)1 + fVar16;
      fVar17 = fVar16 * (float10)-1.5707963267959713;
      uVar6 = uVar6 + 1;
    }
    fVar17 = fVar17 + fVar19;
    fVar18 = _DAT_14002a5e0 * fVar16;
LAB_1400084d7:
    fVar19 = fVar17 - fVar18;
    *param_2 = fVar19;
    uStack_100 = (ushort)((unkuint10)fVar19 >> 0x40);
    if (0x16 < (int)(uVar12 - (uStack_100 & 0x7fff))) {
      fVar20 = fVar17 - fVar16 * (float10)-1.074634655497831e-12;
      fVar18 = _DAT_14002a620 * fVar16 -
               ((fVar17 - fVar20) - fVar16 * (float10)-1.074634655497831e-12);
      fVar19 = fVar20 - fVar18;
      *param_2 = fVar19;
      uStack_f0 = (ushort)((unkuint10)fVar19 >> 0x40);
      fVar17 = fVar20;
      if (0x3d < (int)(uVar12 - (uStack_f0 & 0x7fff))) {
        fVar17 = fVar20 - fVar16 * (float10)6.368317163513703e-25;
        fVar18 = _DAT_14002a640 * fVar16 -
                 ((fVar20 - fVar17) - fVar16 * (float10)6.368317163513703e-25);
        fVar19 = fVar17 - fVar18;
        *param_2 = fVar19;
      }
    }
    param_2[1] = (fVar17 - fVar19) - fVar18;
                    /* WARNING: Read-only address (ram,0x00014002a5c0) is written */
                    /* WARNING: Read-only address (ram,0x00014002a5e0) is written */
                    /* WARNING: Read-only address (ram,0x00014002a5f0) is written */
                    /* WARNING: Read-only address (ram,0x00014002a600) is written */
                    /* WARNING: Read-only address (ram,0x00014002a620) is written */
                    /* WARNING: Read-only address (ram,0x00014002a640) is written */
    return uVar6;
  }
  if (uVar12 == 0x7fff) {
    *param_2 = fVar19 - fVar19;
    param_2[1] = fVar19 - fVar19;
    return 0;
  }
  fVar16 = ABS(fVar19);
  local_a8._8_2_ = SUB102((unkuint10)fVar16 >> 0x40,0);
  uVar15 = (ulonglong)(ushort)local_a8._8_2_;
  local_a8._0_8_ = SUB108(fVar16,0);
  uVar6 = (uint)(ushort)local_a8._8_2_;
  fVar17 = fVar16;
  if (uVar15 == 0x7fff) {
    iVar10 = (0x8000000000000000 < (ulonglong)local_a8._0_8_) + 0x7fffffff;
LAB_140008619:
    if (NAN(fVar19) ||
        0x7ffe < uVar15 &&
        (ulonglong)((ulonglong)local_a8._0_8_ < 0x8000000000000000) <= uVar15 - 0x7fff)
    goto LAB_1400087bc;
    uVar9 = 0x17 - iVar10;
    iVar10 = iVar10 + -0x17;
    if (uVar15 == 0) {
      uVar5 = local_a8._8_2_ << 1 | (ushort)((unkuint10)fVar16 >> 0x30) >> 0xf;
      uVar11 = local_a8._0_8_ * 2;
      goto LAB_140008698;
    }
  }
  else {
    if (local_a8._8_2_ != 0) {
      iVar10 = (ushort)local_a8._8_2_ - 0x3fff;
      goto LAB_140008619;
    }
    if (local_a8._0_8_ != 0) {
      uVar11 = (ulonglong)local_a8._0_8_ >> 0x10;
      lVar13 = 0x3f;
      if (uVar11 != 0) {
        for (; uVar11 >> lVar13 == 0; lVar13 = lVar13 + -1) {
        }
      }
      lVar2 = 0x3f;
      if (local_a8._0_8_ << 0x30 != 0) {
        for (; (ulonglong)(local_a8._0_8_ << 0x30) >> lVar2 == 0; lVar2 = lVar2 + -1) {
        }
      }
      uVar9 = (uint)lVar2 ^ 0x3f | 0x40;
      if (uVar11 != 0) {
        uVar9 = (uint)lVar13 ^ 0x3f;
      }
      iVar10 = -0x3fee - uVar9;
      goto LAB_140008619;
    }
    if (NAN(fVar19)) goto LAB_1400087bc;
    uVar9 = 0x80000017;
    iVar10 = 0x7fffffe9;
    uVar11 = 0;
    uVar5 = 0;
LAB_140008698:
    lVar13 = 0x3f;
    if (uVar11 != 0) {
      for (; uVar11 >> lVar13 == 0; lVar13 = lVar13 + -1) {
      }
    }
    lVar2 = 0x3f;
    if (uVar5 != 0) {
      for (; uVar5 >> lVar2 == 0; lVar2 = lVar2 + -1) {
      }
    }
    uVar6 = (uint)lVar2 ^ 0x3f;
    if (uVar5 == 0) {
      uVar6 = ((uint)lVar13 ^ 0x3f) + 0x40;
    }
    uVar6 = 0x40 - uVar6;
  }
  if ((int)uVar9 < 0) {
    if ((int)-uVar6 < (int)uVar9) {
      local_88 = local_a8._0_8_;
      sStack_80 = local_a8._8_2_ - (short)iVar10;
      fVar17 = (float10)CONCAT28(sStack_80,local_a8._0_8_);
    }
    else {
      fVar17 = (float10)0;
      if ((int)(-0x40 - uVar6) <= (int)uVar9) {
        iVar7 = 1 - (uVar9 + uVar6);
        if (iVar10 < iVar7) {
          iVar7 = iVar10;
        }
        bVar8 = 0;
        for (uVar15 = uVar15 | 0x10000; (uVar15 & 1) == 0; uVar15 = uVar15 >> 1 | 0x8000000000000000
            ) {
          bVar8 = bVar8 + 1;
        }
        bVar8 = bVar8 | 0x40;
        lVar13 = 0;
        if (local_a8._0_8_ != 0) {
          for (; ((ulonglong)local_a8._0_8_ >> lVar13 & 1) == 0; lVar13 = lVar13 + 1) {
          }
        }
        if (local_a8._0_8_ != 0) {
          bVar8 = (byte)lVar13;
        }
        bVar4 = (char)iVar7 - 1;
        uVar15 = (ulonglong)local_a8._0_8_ >> (bVar4 & 0x3f) | 0L << 0x40 - (bVar4 & 0x3f);
        if ((bVar4 & 0x40) != 0) {
          uVar15 = 0;
        }
        local_98 = ~(ulonglong)((bVar4 & 0x7f) == bVar8) &
                   (-(ulonglong)(uVar15 + 1 == 0) << 0x3f | uVar15 + 1 >> 1);
        uStack_90 = 0;
        fVar17 = (float10)(unkuint10)local_98;
      }
    }
  }
  else {
    fVar17 = (float10)INFINITY;
    if ((int)uVar9 <= (int)(0x7ffe - uVar6)) {
      iVar10 = uVar6 + uVar9;
      if (iVar10 == 0 || SCARRY4(uVar6,uVar9) != iVar10 < 0) {
        bVar8 = (byte)uVar9 & 0x3f;
        uVar14 = local_a8._0_8_ << ((byte)uVar9 & 0x3f);
        uVar11 = uVar14;
        local_58 = 0;
        if ((uVar9 & 0x40) == 0) {
          uVar11 = uVar15 << bVar8 | (ulonglong)local_a8._0_8_ >> 0x40 - bVar8;
          local_58 = uVar14;
        }
        uStack_50 = (undefined2)uVar11;
        fVar17 = (float10)CONCAT28(uStack_50,local_58);
      }
      else if ((int)uVar6 < 1) {
        bVar8 = 1 - (char)uVar6;
        local_68 = 0;
        if ((bVar8 & 0x40) == 0) {
          local_68 = local_a8._0_8_ << (bVar8 & 0x3f);
        }
        uStack_60 = (undefined2)iVar10;
        fVar17 = (float10)CONCAT28(uStack_60,local_68);
      }
      else {
        local_78 = local_a8._0_8_;
        sStack_70 = (short)uVar9 + local_a8._8_2_;
        fVar17 = (float10)CONCAT28(sStack_70,local_a8._0_8_);
      }
    }
  }
LAB_1400087bc:
  local_2a = in_FPUControlWord | 0xc00;
  local_38 = (int)ROUND(fVar17);
  local_e8[0] = (double)local_38;
  fVar17 = (fVar17 - (float10)local_38) * (float10)16777216.0;
  local_28 = in_FPUControlWord | 0xc00;
  local_40 = (int)ROUND(fVar17);
  local_e8[1] = (double)local_40;
  local_e8[2] = (double)((fVar17 - (float10)local_40) * (float10)16777216.0);
  lVar13 = 2;
  do {
    pdVar1 = local_e8 + lVar13;
    lVar13 = lVar13 + -1;
  } while (*pdVar1 == 0.0);
  local_b8._0_10_ = fVar19;
  local_a8._0_10_ = fVar16;
  local_3c = local_40;
  local_34 = local_38;
  uVar12 = FUN_140008a80((longlong)local_e8,(undefined1 (*) [16])&local_118,
                         (ulonglong)(uVar12 - 0x4016),(ulonglong)((int)lVar13 + 2),2);
  dVar21 = local_110 - ((local_110 + local_118) - local_118);
  fVar19 = (float10)(local_110 + local_118);
  if ((short)uVar3 < 0) {
    *param_2 = -fVar19;
    param_2[1] = -(float10)dVar21;
    return -uVar12;
  }
  *param_2 = fVar19;
  param_2[1] = (float10)dVar21;
  return uVar12;
}

