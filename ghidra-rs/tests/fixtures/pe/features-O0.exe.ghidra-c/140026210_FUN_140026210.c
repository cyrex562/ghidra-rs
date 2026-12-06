
/* WARNING: Removing unreachable block (ram,0x0001400264d4) */

void FUN_140026210(undefined1 (*param_1) [16],ulonglong param_2,float10 *param_3)

{
  short sVar1;
  longlong lVar2;
  float10 fVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [15];
  undefined1 auVar12 [15];
  undefined1 auVar13 [15];
  undefined1 auVar14 [15];
  undefined1 auVar15 [11];
  undefined1 auVar16 [15];
  undefined1 auVar17 [15];
  undefined1 auVar18 [14];
  ushort uVar19;
  byte bVar20;
  byte bVar21;
  uint uVar22;
  uint uVar23;
  ulonglong uVar24;
  undefined1 (*pauVar25) [16];
  longlong lVar26;
  uint uVar27;
  uint uVar28;
  int iVar29;
  uint uVar30;
  byte bVar31;
  ulonglong uVar32;
  undefined1 uVar34;
  undefined1 uVar35;
  undefined1 uVar36;
  undefined4 extraout_XMM0_Dc;
  uint extraout_XMM0_Dc_00;
  undefined8 extraout_XMM0_Qb;
  undefined1 auVar33 [16];
  undefined1 auVar37 [16];
  float10 local_f8;
  float10 local_e8;
  float10 local_d8;
  float10 local_c8 [2];
  undefined1 local_a8 [16];
  ulonglong local_98;
  ushort uStack_90;
  float10 local_88;
  ulonglong local_78;
  short sStack_70;
  longlong local_68;
  ushort uStack_60;
  undefined8 local_58;
  ushort uStack_50;
  
  local_f8 = *param_3;
  if (param_2 == 0) {
    uVar27 = 1;
  }
  else {
    uVar19 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar19 != 0) {
      for (; uVar19 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar28 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar27 = 0x10;
    if (uVar28 < 0x10) {
      uVar27 = uVar28;
    }
  }
  uVar27 = -uVar27 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) + uVar27) - 1 & 0xffff;
  uVar28 = uVar27 >> 2;
  switch(uVar28) {
  case 0:
    break;
  case 1:
    *(int *)*param_1 = (int)ROUND(local_f8);
    break;
  case 2:
    *(longlong *)*param_1 = (longlong)ROUND(local_f8);
    break;
  case 3:
    local_e8 = local_f8;
    uVar24 = FUN_1400266c0((ulonglong *)&local_e8);
    *(ulonglong *)*param_1 = uVar24;
    *(undefined4 *)(*param_1 + 8) = extraout_XMM0_Dc;
    break;
  case 4:
    uVar24 = FUN_1400266c0((ulonglong *)&local_f8);
    *(ulonglong *)*param_1 = uVar24;
    *(undefined8 *)(*param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    local_a8._8_2_ = SUB102((unkuint10)local_f8 >> 0x40,0);
    uVar24 = (ulonglong)(ushort)local_a8._8_2_;
    local_a8._0_8_ = SUB108(local_f8,0);
    uVar22 = (uint)(ushort)local_a8._8_2_;
    if ((~uVar22 & 0x7fff) == 0) {
LAB_14002639e:
      iVar29 = 0;
    }
    else if ((local_a8._8_2_ & 0x7fff) == 0) {
      if (local_a8._0_8_ == 0) goto LAB_14002639e;
      uVar32 = 0x3f;
      if (local_a8._0_8_ != 0) {
        for (; (ulonglong)local_a8._0_8_ >> uVar32 == 0; uVar32 = uVar32 - 1) {
        }
      }
      local_a8._0_8_ = local_a8._0_8_ << ((byte)(uVar32 ^ 0x3f) & 0x3f);
      uVar24 = (ulonglong)(uVar22 & 0x8000) | 0x3ffe;
      iVar29 = -0x3ffd - (int)(uVar32 ^ 0x3f);
    }
    else {
      uVar24 = (ulonglong)(uVar22 & 0x8000) | 0x3ffe;
      iVar29 = (uVar22 & 0x7fff) - 0x3ffe;
    }
    uVar23 = uVar27 * 8 == iVar29 | 0x40;
    uVar30 = iVar29 - uVar23;
    local_c8[0] = local_f8;
    uVar22 = 0;
    if (0 < (int)uVar30) {
      uStack_90 = (ushort)uVar24;
      fVar3 = (float10)CONCAT28(uStack_90,local_a8._0_8_);
      local_c8[0] = fVar3;
      uVar22 = uVar30;
      local_98 = local_a8._0_8_;
      if (!NAN(fVar3)) {
        local_88 = fVar3;
        if ((ulonglong)(uStack_90 & 0x7fff) < 0x8000 &&
            (ulonglong)(0x7fffffffffffffff < (ulonglong)local_a8._0_8_) <=
            0x7fff - (ulonglong)(uStack_90 & 0x7fff)) {
          uVar30 = (uint)uVar24 & 0x7fff;
          if ((uVar24 & 0x7fff) == 0) {
            lVar26 = 0x3f;
            if (local_a8._0_8_ * 2 != 0) {
              for (; (ulonglong)(local_a8._0_8_ * 2) >> lVar26 == 0; lVar26 = lVar26 + -1) {
              }
            }
            uVar32 = uVar24 * 2 - ((longlong)local_a8._0_8_ >> 0x3f) & 0xffff;
            lVar2 = 0x3f;
            if (uVar32 != 0) {
              for (; uVar32 >> lVar2 == 0; lVar2 = lVar2 + -1) {
              }
            }
            uVar30 = (uint)lVar2 ^ 0x3f;
            if (uVar32 == 0) {
              uVar30 = ((uint)lVar26 ^ 0x3f) + 0x40;
            }
            uVar30 = 0x40 - uVar30;
          }
          if ((int)(0x7ffe - uVar30) < (int)uVar23) {
            local_c8[0] = (float10)INFINITY;
            if ((uVar24 & 0x8000) != 0) {
              local_c8[0] = (float10)-INFINITY;
            }
            local_d8 = fVar3;
          }
          else if (uVar30 + uVar23 == 0) {
            local_58 = 0;
            uStack_50 = uStack_90 & 0x8000 | (ushort)(local_a8._0_8_ << ((byte)uVar23 & 0x3f));
            local_c8[0] = (float10)((unkuint10)uStack_50 << 0x40);
          }
          else if ((int)uVar30 < 1) {
            bVar20 = 1 - (char)uVar30;
            local_68 = 0;
            if ((bVar20 & 0x40) == 0) {
              local_68 = local_a8._0_8_ << (bVar20 & 0x3f);
            }
            uStack_60 = (ushort)(uVar30 + uVar23) | uStack_90 & 0x8000;
            local_c8[0] = (float10)CONCAT28(uStack_60,local_68);
          }
          else {
            sStack_70 = (short)uVar23 + uStack_90;
            local_c8[0] = (float10)CONCAT28(sStack_70,local_a8._0_8_);
            local_78 = local_a8._0_8_;
          }
        }
      }
    }
    local_a8._0_10_ = local_f8;
    uVar24 = FUN_1400266c0((ulonglong *)local_c8);
    uVar23 = uVar22 >> 5;
    if (uVar23 != 0) {
      uVar32 = (ulonglong)(uVar23 << 2) - 4;
      uVar30 = (uint)uVar32;
      pauVar25 = param_1;
      if ((~uVar30 & 0x1c) != 0) {
        uVar32 = (ulonglong)(((uint)(uVar32 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar25 = 0;
          pauVar25 = (undefined1 (*) [16])(*pauVar25 + 4);
          uVar32 = uVar32 - 1;
        } while (uVar32 != 0);
      }
      if (0x1b < uVar30) {
        do {
          *pauVar25 = (undefined1  [16])0x0;
          pauVar25[1] = (undefined1  [16])0x0;
          pauVar25 = pauVar25 + 2;
        } while (pauVar25 != (undefined1 (*) [16])(*param_1 + (uVar23 << 2)));
      }
    }
    *(uint *)(*param_1 + (ulonglong)uVar23 * 4) = extraout_XMM0_Dc_00 << ((byte)uVar22 & 0x1f);
    if (uVar28 != uVar23 + 1) {
      uVar32 = (ulonglong)uVar23 * 4 + 4;
      do {
        *(uint *)(*param_1 + uVar32) = extraout_XMM0_Dc_00;
        uVar32 = uVar32 + 4;
      } while (uVar28 * 4 != uVar32);
    }
    if (uVar27 == 0) {
      param_1 = (undefined1 (*) [16])0x1;
    }
    bVar21 = (byte)uVar22 & 7;
    uVar32 = (ulonglong)(extraout_XMM0_Dc_00 & 1) << bVar21 | uVar24 >> 0x40 - bVar21;
    lVar26 = uVar24 << bVar21;
    uVar24 = (ulonglong)(uVar22 >> 3);
    bVar20 = (byte)uVar32;
    if ((~uVar22 & 7) == 0) {
      bVar31 = bVar20;
    }
    else {
      bVar31 = -2 << bVar21 & (*param_1)[uVar24 + 8] | bVar20;
    }
    uVar32 = uVar32 << 0x38;
    (*param_1)[uVar24] = (byte)lVar26 | (*param_1)[uVar24] & ~(-1 << bVar21);
    auVar11._8_5_ = 0;
    auVar11._0_8_ = uVar32;
    auVar11[0xd] = bVar20;
    auVar11[0xe] = bVar20;
    uVar36 = (undefined1)((ulonglong)lVar26 >> 0x38);
    auVar12._8_4_ = 0;
    auVar12._0_8_ = uVar32;
    auVar12[0xc] = uVar36;
    auVar12._13_2_ = auVar11._13_2_;
    auVar13._8_3_ = 0;
    auVar13._0_8_ = uVar32;
    auVar13[0xb] = uVar36;
    auVar13._12_3_ = auVar12._12_3_;
    uVar35 = (undefined1)((ulonglong)lVar26 >> 0x30);
    auVar14._8_2_ = 0;
    auVar14._0_8_ = uVar32;
    auVar14[10] = uVar35;
    auVar14._11_4_ = auVar13._11_4_;
    auVar16[8] = 0;
    auVar16._0_8_ = uVar32;
    auVar16[9] = uVar35;
    auVar16._10_5_ = auVar14._10_5_;
    uVar34 = (undefined1)((ulonglong)lVar26 >> 0x28);
    auVar17[8] = uVar34;
    auVar17._0_8_ = uVar32;
    auVar17._9_6_ = auVar16._9_6_;
    auVar6._1_7_ = auVar17._8_7_;
    auVar6[0] = uVar34;
    auVar6._8_8_ = 0;
    auVar5._10_6_ = 0;
    auVar5._0_10_ = SUB1610(auVar6 << 0x38,6);
    auVar4._11_5_ = 0;
    auVar4._0_11_ = SUB1611(auVar5 << 0x30,5);
    auVar18._12_2_ = 0;
    auVar18._0_12_ = SUB1612(auVar4 << 0x28,4);
    auVar33._0_2_ = (undefined2)((ulonglong)lVar26 >> 8);
    auVar33._2_14_ = auVar18 << 0x10;
    auVar15[9] = bVar20;
    auVar15._0_9_ = (unkuint9)0;
    auVar15[10] = bVar20;
    auVar10._10_6_ = 0;
    auVar10._0_10_ = SUB1610(ZEXT416(CONCAT31(CONCAT21(auVar15._9_2_,uVar36),uVar36)) << 0x38,6);
    auVar9._11_5_ = 0;
    auVar9._0_11_ = SUB1611(auVar10 << 0x30,5);
    auVar8._12_4_ = 0;
    auVar8._0_12_ = SUB1612(auVar9 << 0x28,4);
    auVar7._13_3_ = 0;
    auVar7._0_13_ = SUB1613(auVar8 << 0x20,3);
    auVar37._2_14_ = SUB1614(auVar7 << 0x18,2);
    auVar37._0_2_ = (undefined2)((ulonglong)lVar26 >> 0x18);
    *(uint *)(*param_1 + uVar24 + 1) = auVar37._0_4_ << 0x10 | auVar33._0_4_;
    (*param_1)[uVar24 + 5] = uVar34;
    (*param_1)[uVar24 + 6] = uVar35;
    (*param_1)[uVar24 + 7] = uVar36;
    (*param_1)[uVar24 + 8] = bVar31;
  }
  return;
}

