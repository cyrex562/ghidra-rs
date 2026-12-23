
/* WARNING: Removing unreachable block (ram,0x0001400252b4) */

undefined1 __cdecl __fixxfei(uchar *param_1,ulong64 param_2,float10 *param_3)

{
  short sVar1;
  longlong lVar2;
  longlong lVar3;
  float10 fVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [15];
  undefined1 auVar13 [15];
  undefined1 auVar14 [15];
  undefined1 auVar15 [15];
  undefined1 auVar16 [11];
  undefined1 auVar17 [15];
  undefined1 auVar18 [15];
  undefined1 auVar19 [14];
  undefined1 uVar20;
  ushort uVar21;
  byte bVar22;
  byte bVar23;
  uint uVar24;
  float10 *pfVar25;
  undefined1 (*pauVar26) [16];
  ulonglong uVar27;
  uint uVar28;
  uint uVar29;
  int iVar30;
  uint uVar31;
  ulonglong uVar32;
  byte bVar33;
  ulonglong uVar34;
  uint uVar35;
  uchar uVar37;
  uchar uVar38;
  uchar uVar39;
  undefined8 extraout_XMM0_Qa;
  undefined8 extraout_XMM0_Qa_00;
  ulonglong extraout_XMM0_Qa_01;
  uint extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  ulonglong extraout_XMM0_Qb_00;
  undefined1 auVar36 [16];
  undefined1 auVar40 [16];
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
  float10 *local_68;
  ushort uStack_60;
  undefined8 local_58;
  ushort uStack_50;
  
  local_f8 = *param_3;
  if (param_2 == 0) {
    uVar28 = 1;
  }
  else {
    uVar21 = (short)(((uint)param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar21 != 0) {
      for (; uVar21 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar29 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar28 = 0x10;
    if (uVar29 < 0x10) {
      uVar28 = uVar29;
    }
  }
  uVar29 = (uint)param_2 & 7;
  uVar28 = -uVar28 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((short)uVar29 == 0)
                              ) + uVar28) - 1 & 0xffff;
  uVar35 = uVar28 >> 2;
  uVar20 = 0x88;
  switch(uVar35) {
  case 0:
    goto switchD_140025096_caseD_0;
  case 1:
    uVar34 = (ulonglong)(uint)(int)ROUND(local_f8);
    *(int *)param_1 = (int)ROUND(local_f8);
    break;
  case 2:
    uVar34 = (ulonglong)ROUND(local_f8);
    *(ulonglong *)param_1 = uVar34;
    break;
  case 3:
    local_e8 = local_f8;
    __fixxfti((ulong128 *)&local_e8,(float10 *)(ulonglong)uVar29);
    *(undefined8 *)param_1 = extraout_XMM0_Qa_00;
    *(int *)(param_1 + 8) = (int)extraout_XMM0_Qb_00;
    uVar34 = extraout_XMM0_Qb_00;
    break;
  case 4:
    __fixxfti((ulong128 *)&local_f8,(float10 *)(ulonglong)uVar29);
    uVar34 = extraout_XMM0_Qb >> 0x20;
    *(undefined8 *)param_1 = extraout_XMM0_Qa;
    *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    local_a8._8_2_ = SUB102((unkuint10)local_f8 >> 0x40,0);
    pfVar25 = (float10 *)(ulonglong)(ushort)local_a8._8_2_;
    local_a8._0_8_ = SUB108(local_f8,0);
    uVar29 = (uint)(ushort)local_a8._8_2_;
    if ((~uVar29 & 0x7fff) == 0) {
LAB_14002517e:
      iVar30 = 0;
    }
    else if ((local_a8._8_2_ & 0x7fff) == 0) {
      if (local_a8._0_8_ == 0) goto LAB_14002517e;
      uVar34 = 0x3f;
      if (local_a8._0_8_ != 0) {
        for (; (ulonglong)local_a8._0_8_ >> uVar34 == 0; uVar34 = uVar34 - 1) {
        }
      }
      local_a8._0_8_ = local_a8._0_8_ << ((byte)(uVar34 ^ 0x3f) & 0x3f);
      pfVar25 = (float10 *)((ulonglong)(uVar29 & 0x8000) | 0x3ffe);
      iVar30 = -0x3ffd - (int)(uVar34 ^ 0x3f);
    }
    else {
      pfVar25 = (float10 *)((ulonglong)(uVar29 & 0x8000) | 0x3ffe);
      iVar30 = (uVar29 & 0x7fff) - 0x3ffe;
    }
    uVar24 = uVar28 * 8 == iVar30 | 0x40;
    uVar31 = iVar30 - uVar24;
    local_c8[0] = local_f8;
    uVar29 = 0;
    if (0 < (int)uVar31) {
      uStack_90 = (ushort)pfVar25;
      fVar4 = (float10)CONCAT28(uStack_90,local_a8._0_8_);
      local_c8[0] = fVar4;
      uVar29 = uVar31;
      local_98 = local_a8._0_8_;
      if (!NAN(fVar4)) {
        local_88 = fVar4;
        if ((ulonglong)(uStack_90 & 0x7fff) < 0x8000 &&
            (ulonglong)(0x7fffffffffffffff < (ulonglong)local_a8._0_8_) <=
            0x7fff - (ulonglong)(uStack_90 & 0x7fff)) {
          uVar31 = (uint)pfVar25 & 0x7fff;
          if (((ulonglong)pfVar25 & 0x7fff) == 0) {
            lVar2 = 0x3f;
            if (local_a8._0_8_ * 2 != 0) {
              for (; (ulonglong)(local_a8._0_8_ * 2) >> lVar2 == 0; lVar2 = lVar2 + -1) {
              }
            }
            uVar34 = (longlong)pfVar25 * 2 - ((longlong)local_a8._0_8_ >> 0x3f) & 0xffff;
            lVar3 = 0x3f;
            if (uVar34 != 0) {
              for (; uVar34 >> lVar3 == 0; lVar3 = lVar3 + -1) {
              }
            }
            uVar31 = (uint)lVar3 ^ 0x3f;
            if (uVar34 == 0) {
              uVar31 = ((uint)lVar2 ^ 0x3f) + 0x40;
            }
            uVar31 = 0x40 - uVar31;
          }
          if ((int)(0x7ffe - uVar31) < (int)uVar24) {
            local_c8[0] = (float10)INFINITY;
            if (((ulonglong)pfVar25 & 0x8000) != 0) {
              local_c8[0] = (float10)-INFINITY;
            }
            local_d8 = fVar4;
          }
          else if (uVar31 + uVar24 == 0) {
            pfVar25 = (float10 *)(local_a8._0_8_ << ((byte)uVar24 & 0x3f));
            local_58 = 0;
            uStack_50 = uStack_90 & 0x8000 | (ushort)pfVar25;
            local_c8[0] = (float10)((unkuint10)uStack_50 << 0x40);
          }
          else if ((int)uVar31 < 1) {
            bVar22 = 1 - (char)uVar31;
            pfVar25 = (float10 *)0x0;
            if ((bVar22 & 0x40) == 0) {
              pfVar25 = (float10 *)(local_a8._0_8_ << (bVar22 & 0x3f));
            }
            uStack_60 = (ushort)(uVar31 + uVar24) | uStack_90 & 0x8000;
            local_c8[0] = (float10)CONCAT28(uStack_60,pfVar25);
            local_68 = pfVar25;
          }
          else {
            sStack_70 = (short)uVar24 + uStack_90;
            local_c8[0] = (float10)CONCAT28(sStack_70,local_a8._0_8_);
            local_78 = local_a8._0_8_;
          }
        }
      }
    }
    local_a8._0_10_ = local_f8;
    __fixxfti((ulong128 *)local_c8,pfVar25);
    uVar24 = uVar29 >> 5;
    if (uVar24 != 0) {
      uVar34 = (ulonglong)(uVar24 << 2) - 4;
      uVar31 = (uint)uVar34;
      pauVar26 = (undefined1 (*) [16])param_1;
      if ((~uVar31 & 0x1c) != 0) {
        uVar34 = (ulonglong)(((uint)(uVar34 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar26 = 0;
          pauVar26 = (undefined1 (*) [16])(*pauVar26 + 4);
          uVar34 = uVar34 - 1;
        } while (uVar34 != 0);
      }
      if (0x1b < uVar31) {
        do {
          *pauVar26 = (undefined1  [16])0x0;
          pauVar26[1] = (undefined1  [16])0x0;
          pauVar26 = pauVar26 + 2;
        } while (pauVar26 != (undefined1 (*) [16])(param_1 + (uVar24 << 2)));
      }
    }
    *(uint *)(param_1 + (ulonglong)uVar24 * 4) = extraout_XMM0_Dc << ((byte)uVar29 & 0x1f);
    if (uVar35 != uVar24 + 1) {
      uVar34 = (ulonglong)uVar24 * 4 + 4;
      do {
        *(uint *)(param_1 + uVar34) = extraout_XMM0_Dc;
        uVar34 = uVar34 + 4;
      } while (uVar35 * 4 != uVar34);
    }
    if (uVar28 == 0) {
      param_1 = (uchar *)0x1;
    }
    bVar23 = (byte)uVar29 & 7;
    uVar34 = (ulonglong)(extraout_XMM0_Dc & 1) << bVar23 | extraout_XMM0_Qa_01 >> 0x40 - bVar23;
    uVar27 = extraout_XMM0_Qa_01 << bVar23;
    uVar32 = (ulonglong)(uVar29 >> 3);
    bVar22 = (byte)uVar34;
    if ((~uVar29 & 7) == 0) {
      bVar33 = bVar22;
    }
    else {
      bVar33 = -2 << bVar23 & param_1[uVar32 + 8] | bVar22;
    }
    uVar34 = uVar34 << 0x38 | uVar27 >> 8;
    param_1[uVar32] = (byte)uVar27 | param_1[uVar32] & ~(-1 << bVar23);
    auVar12._8_5_ = 0;
    auVar12._0_8_ = uVar34;
    auVar12[0xd] = bVar22;
    auVar12[0xe] = bVar22;
    uVar39 = (uchar)(uVar27 >> 0x38);
    auVar13._8_4_ = 0;
    auVar13._0_8_ = uVar34;
    auVar13[0xc] = uVar39;
    auVar13._13_2_ = auVar12._13_2_;
    auVar14._8_3_ = 0;
    auVar14._0_8_ = uVar34;
    auVar14[0xb] = uVar39;
    auVar14._12_3_ = auVar13._12_3_;
    uVar38 = (uchar)(uVar27 >> 0x30);
    auVar15._8_2_ = 0;
    auVar15._0_8_ = uVar34;
    auVar15[10] = uVar38;
    auVar15._11_4_ = auVar14._11_4_;
    auVar17[8] = 0;
    auVar17._0_8_ = uVar34;
    auVar17[9] = uVar38;
    auVar17._10_5_ = auVar15._10_5_;
    uVar37 = (uchar)(uVar27 >> 0x28);
    auVar18[8] = uVar37;
    auVar18._0_8_ = uVar34;
    auVar18._9_6_ = auVar17._9_6_;
    auVar7._1_7_ = auVar18._8_7_;
    auVar7[0] = uVar37;
    auVar7._8_8_ = 0;
    auVar6._10_6_ = 0;
    auVar6._0_10_ = SUB1610(auVar7 << 0x38,6);
    auVar5._11_5_ = 0;
    auVar5._0_11_ = SUB1611(auVar6 << 0x30,5);
    auVar19._12_2_ = 0;
    auVar19._0_12_ = SUB1612(auVar5 << 0x28,4);
    auVar36._0_2_ = (undefined2)(uVar27 >> 8);
    auVar36._2_14_ = auVar19 << 0x10;
    auVar16[9] = bVar22;
    auVar16._0_9_ = (unkuint9)0;
    auVar16[10] = bVar22;
    auVar11._10_6_ = 0;
    auVar11._0_10_ = SUB1610(ZEXT416(CONCAT31(CONCAT21(auVar16._9_2_,uVar39),uVar39)) << 0x38,6);
    auVar10._11_5_ = 0;
    auVar10._0_11_ = SUB1611(auVar11 << 0x30,5);
    auVar9._12_4_ = 0;
    auVar9._0_12_ = SUB1612(auVar10 << 0x28,4);
    auVar8._13_3_ = 0;
    auVar8._0_13_ = SUB1613(auVar9 << 0x20,3);
    auVar40._2_14_ = SUB1614(auVar8 << 0x18,2);
    auVar40._0_2_ = (undefined2)(uVar27 >> 0x18);
    *(uint *)(param_1 + uVar32 + 1) = auVar40._0_4_ << 0x10 | auVar36._0_4_;
    param_1[uVar32 + 5] = uVar37;
    param_1[uVar32 + 6] = uVar38;
    param_1[uVar32 + 7] = uVar39;
    param_1[uVar32 + 8] = bVar33;
  }
  uVar20 = (undefined1)uVar34;
switchD_140025096_caseD_0:
  return uVar20;
}

