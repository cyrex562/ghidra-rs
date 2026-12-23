
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl sqrtq(float16 *__return_storage_ptr__,float16 param_1)

{
  ushort uVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  ulonglong uVar10;
  longlong lVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  compiler_rt_comparef_Order cVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  int iVar23;
  uint uVar24;
  int iVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  int iVar34;
  uint uVar35;
  uint uVar36;
  uint uVar37;
  bool bVar38;
  uint in_stack_0000001c;
  uint in_stack_00000020;
  undefined4 in_stack_ffffff58;
  undefined4 in_stack_ffffff5c;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  
  uVar12 = in_stack_00000020 >> 0x10;
  bVar38 = 0x7ffe < uVar12;
  if (bVar38 || bVar38 < (bVar38 || bVar38 < (bVar38 || bVar38 < (uVar12 - 0x7fff < 0xffff8002)))) {
    in_stack_ffffff5c = 0x40e14e;
    auVar7._8_4_ = in_stack_0000001c;
    auVar7._0_8_ = SUB168((undefined1  [16])param_1 >> 0x40,0);
    auVar7._12_4_ = in_stack_00000020;
    cVar17 = __cmptf2((float16)auVar7,(float16)ZEXT816(0));
    if ((cVar17 == eq) ||
       ((in_stack_00000020 == 0x7fff0000 && param_1._12_4_ == 0) &&
        (param_1._8_4_ == 0 && in_stack_0000001c == 0))) {
      goto LAB_0040e126;
    }
    if (in_stack_00000020 < 0x7fff0001 &&
        (uint)(in_stack_0000001c != 0 ||
              -in_stack_0000001c <
              (uint)(param_1._12_4_ != 0 || -param_1._12_4_ < (uint)(param_1._8_4_ != 0))) <=
        0x7fff0000 - in_stack_00000020) {
      auVar6._4_4_ = in_stack_ffffff5c;
      auVar6._0_4_ = in_stack_ffffff58;
      auVar6._8_4_ = param_1._8_4_;
      auVar6._12_4_ = param_1._12_4_;
      auVar9._4_4_ = in_stack_00000020;
      auVar9._0_4_ = in_stack_0000001c;
      auVar9._8_8_ = 0;
      __multf3((float16 *)&local_30,(float16)auVar6,(float16)auVar9);
      uVar12 = (local_24 >> 0x10) - 0x70;
      in_stack_0000001c = local_28;
      param_1._12_4_ = local_2c;
      in_stack_00000020 = local_24;
      param_1._8_4_ = local_30;
      goto LAB_0040db80;
    }
    local_34 = 0x7fff8000;
    param_1._12_4_ = 0;
    in_stack_0000001c = 0;
    param_1._8_4_ = 0;
  }
  else {
LAB_0040db80:
    uVar14 = in_stack_0000001c << 0xf | param_1._12_4_ >> 0x11;
    uVar2 = param_1._8_4_ << 0xf;
    uVar16 = in_stack_00000020 << 0xf | in_stack_0000001c >> 0x11 | 0x80000000;
    uVar15 = param_1._12_4_ << 0xf | param_1._8_4_ >> 0x11;
    if ((uVar12 & 1) != 0) {
      uVar14 = in_stack_0000001c << 0xe | param_1._12_4_ >> 0x12;
      uVar2 = param_1._8_4_ << 0xe;
      uVar16 = (in_stack_00000020 & 0x1ffff) << 0xe | in_stack_0000001c >> 0x12;
      uVar15 = param_1._12_4_ << 0xe | param_1._8_4_ >> 0x12;
    }
    uVar1 = *(ushort *)(&DAT_00439938 + (in_stack_00000020 >> 9 & 0xfe));
    uVar31 = (int)((ulonglong)uVar1 * 0x10000 *
                   (ulonglong)
                   (0xc0000000 -
                   (int)(((ulonglong)uVar16 * (ulonglong)uVar1 * 0x10000 >> 0x20) *
                         (ulonglong)uVar1 * 0x10000 >> 0x20)) >> 0x20) * 2;
    uVar4 = (ulonglong)uVar16 * (ulonglong)uVar31 + ((ulonglong)uVar14 * (ulonglong)uVar31 >> 0x20);
    uVar24 = (uint)(uVar4 >> 0x20);
    lVar3 = (ulonglong)uVar24 * (ulonglong)uVar31 +
            ((uVar4 & 0xffffffff) * (ulonglong)uVar31 >> 0x20);
    iVar25 = (int)lVar3;
    uVar26 = -iVar25;
    uVar18 = (-0x40000000 - (int)((ulonglong)lVar3 >> 0x20)) - (uint)(iVar25 != 0);
    lVar3 = (ulonglong)uVar18 * (ulonglong)uVar31 + ((ulonglong)uVar26 * (ulonglong)uVar31 >> 0x20);
    uVar30 = (uint)lVar3;
    uVar13 = (int)((ulonglong)lVar3 >> 0x20) * 2 | uVar30 >> 0x1f;
    uVar30 = uVar30 * 2;
    uVar10 = (ulonglong)uVar13;
    lVar11 = (ulonglong)uVar24 * (ulonglong)uVar26 +
             ((uVar4 & 0xffffffff) * (ulonglong)uVar26 >> 0x20);
    uVar27 = (uint)((ulonglong)lVar11 >> 0x20);
    lVar3 = (uVar4 & 0xffffffff) * (ulonglong)uVar18;
    uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar31 = (uint)CARRY4((uint)lVar3,(uint)lVar11);
    uVar26 = uVar27 + uVar19;
    lVar3 = (ulonglong)uVar24 * (ulonglong)uVar18 +
            (ulonglong)CONCAT14(CARRY4(uVar27,uVar19) || CARRY4(uVar26,uVar31),uVar26 + uVar31);
    uVar31 = (uint)lVar3;
    uVar18 = (int)((ulonglong)lVar3 >> 0x20) * 2 | uVar31 >> 0x1f;
    uVar31 = uVar31 * 2;
    lVar11 = (ulonglong)uVar18 * (ulonglong)uVar30 + ((ulonglong)uVar31 * (ulonglong)uVar30 >> 0x20)
    ;
    uVar19 = (uint)((ulonglong)lVar11 >> 0x20);
    lVar3 = (ulonglong)uVar31 * (ulonglong)uVar13;
    uVar13 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar31 = (uint)CARRY4((uint)lVar3,(uint)lVar11);
    uVar26 = uVar13 + uVar19;
    lVar3 = uVar18 * uVar10 +
            (ulonglong)CONCAT14(CARRY4(uVar13,uVar19) || CARRY4(uVar26,uVar31),uVar26 + uVar31);
    iVar25 = (int)lVar3;
    uVar31 = -iVar25;
    uVar18 = (-0x40000000 - (int)((ulonglong)lVar3 >> 0x20)) - (uint)(iVar25 != 0);
    lVar11 = uVar10 * uVar31 + ((ulonglong)uVar30 * (ulonglong)uVar31 >> 0x20);
    uVar13 = (uint)((ulonglong)lVar11 >> 0x20);
    lVar3 = (ulonglong)uVar30 * (ulonglong)uVar18;
    uVar30 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar31 = (uint)CARRY4((uint)lVar3,(uint)lVar11);
    uVar26 = uVar30 + uVar13;
    lVar3 = uVar10 * uVar18 +
            (ulonglong)CONCAT14(CARRY4(uVar30,uVar13) || CARRY4(uVar26,uVar31),uVar26 + uVar31);
    uVar13 = (uint)lVar3;
    uVar20 = (int)((ulonglong)lVar3 >> 0x20) << 1 | uVar13 >> 0x1f;
    uVar13 = uVar13 * 2;
    uVar18 = (uint)((ulonglong)uVar13 * (ulonglong)uVar14);
    lVar3 = (ulonglong)uVar20 * (ulonglong)uVar14 + ((ulonglong)uVar13 * (ulonglong)uVar14 >> 0x20);
    uVar31 = (uint)lVar3;
    uVar28 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar21 = (uint)((ulonglong)uVar13 * (ulonglong)uVar16 >> 0x20);
    uVar14 = (uint)((ulonglong)uVar13 * (ulonglong)uVar16);
    uVar19 = uVar14 + uVar31;
    uVar14 = (uint)CARRY4(uVar14,uVar31);
    uVar26 = uVar21 + uVar28;
    uVar32 = uVar26 + uVar14;
    uVar24 = (uint)((ulonglong)uVar20 * (ulonglong)uVar16);
    uVar27 = uVar24 + uVar32;
    lVar3 = (ulonglong)uVar20 * (ulonglong)uVar2 + ((ulonglong)uVar13 * (ulonglong)uVar2 >> 0x20);
    uVar29 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar22 = (uint)((ulonglong)uVar13 * (ulonglong)uVar15 >> 0x20);
    uVar31 = (uint)CARRY4((uint)((ulonglong)uVar13 * (ulonglong)uVar15),(uint)lVar3);
    uVar30 = uVar22 + uVar29;
    lVar3 = (ulonglong)uVar20 * (ulonglong)uVar15 +
            (ulonglong)CONCAT14(CARRY4(uVar22,uVar29) || CARRY4(uVar30,uVar31),uVar30 + uVar31);
    uVar15 = (uint)lVar3;
    uVar22 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar30 = uVar15 + uVar18;
    uVar15 = (uint)CARRY4(uVar15,uVar18);
    uVar31 = uVar22 + uVar19;
    uVar29 = uVar31 + uVar15;
    uVar15 = (uint)(CARRY4(uVar22,uVar19) || CARRY4(uVar31,uVar15));
    uVar33 = uVar27 + uVar15;
    uVar18 = (int)((ulonglong)uVar20 * (ulonglong)uVar16 >> 0x20) +
             (uint)(CARRY4(uVar21,uVar28) || CARRY4(uVar26,uVar14)) + (uint)CARRY4(uVar24,uVar32) +
             (uint)CARRY4(uVar27,uVar15);
    uVar26 = (uint)((ulonglong)uVar33 * (ulonglong)uVar13);
    lVar3 = (ulonglong)uVar18 * (ulonglong)uVar13 + ((ulonglong)uVar33 * (ulonglong)uVar13 >> 0x20);
    uVar15 = (uint)lVar3;
    uVar22 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar21 = (uint)((ulonglong)uVar33 * (ulonglong)uVar20 >> 0x20);
    uVar16 = (uint)((ulonglong)uVar33 * (ulonglong)uVar20);
    uVar19 = uVar16 + uVar15;
    uVar16 = (uint)CARRY4(uVar16,uVar15);
    uVar14 = uVar21 + uVar22;
    uVar32 = uVar14 + uVar16;
    uVar24 = (uint)((ulonglong)uVar18 * (ulonglong)uVar20);
    uVar27 = uVar24 + uVar32;
    lVar3 = (ulonglong)uVar29 * (ulonglong)uVar13 + ((ulonglong)uVar30 * (ulonglong)uVar13 >> 0x20);
    uVar28 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar13 = (uint)((ulonglong)uVar30 * (ulonglong)uVar20 >> 0x20);
    uVar15 = (uint)CARRY4((uint)((ulonglong)uVar30 * (ulonglong)uVar20),(uint)lVar3);
    uVar31 = uVar28 + uVar13;
    lVar3 = (ulonglong)uVar29 * (ulonglong)uVar20 +
            (ulonglong)CONCAT14(CARRY4(uVar28,uVar13) || CARRY4(uVar31,uVar15),uVar31 + uVar15);
    uVar15 = (uint)lVar3;
    uVar13 = (uint)((ulonglong)lVar3 >> 0x20);
    iVar25 = uVar15 + uVar26;
    uVar15 = (uint)CARRY4(uVar15,uVar26);
    uVar31 = uVar13 + uVar19;
    iVar23 = uVar31 + uVar15;
    uVar15 = (uint)(CARRY4(uVar13,uVar19) || CARRY4(uVar31,uVar15));
    iVar34 = uVar27 + uVar15;
    uVar13 = -iVar25;
    uVar31 = (uint)(iVar25 != 0);
    uVar26 = -iVar23;
    uVar19 = uVar26 - uVar31;
    uVar31 = (uint)(iVar23 != 0 || uVar26 < uVar31);
    uVar26 = -iVar34;
    uVar28 = uVar26 - uVar31;
    uVar24 = (-0x40000000 -
             ((int)((ulonglong)uVar18 * (ulonglong)uVar20 >> 0x20) +
              (uint)(CARRY4(uVar21,uVar22) || CARRY4(uVar14,uVar16)) + (uint)CARRY4(uVar24,uVar32) +
             (uint)CARRY4(uVar27,uVar15))) - (uint)(iVar34 != 0 || uVar26 < uVar31);
    uVar27 = (uint)((ulonglong)uVar28 * (ulonglong)uVar33);
    lVar3 = (ulonglong)uVar24 * (ulonglong)uVar33 + ((ulonglong)uVar28 * (ulonglong)uVar33 >> 0x20);
    uVar15 = (uint)lVar3;
    uVar35 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar32 = (uint)((ulonglong)uVar28 * (ulonglong)uVar18 >> 0x20);
    uVar16 = (uint)((ulonglong)uVar28 * (ulonglong)uVar18);
    uVar20 = uVar16 + uVar15;
    uVar15 = (uint)CARRY4(uVar16,uVar15);
    uVar26 = uVar32 + uVar35;
    uVar36 = uVar26 + uVar15;
    uVar21 = (uint)((ulonglong)uVar24 * (ulonglong)uVar18);
    uVar22 = uVar21 + uVar36;
    lVar3 = (ulonglong)uVar24 * (ulonglong)uVar30 + ((ulonglong)uVar28 * (ulonglong)uVar30 >> 0x20);
    uVar30 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar31 = (uint)((ulonglong)uVar28 * (ulonglong)uVar29 >> 0x20);
    uVar16 = (uint)CARRY4((uint)((ulonglong)uVar28 * (ulonglong)uVar29),(uint)lVar3);
    uVar14 = uVar31 + uVar30;
    lVar3 = (ulonglong)uVar24 * (ulonglong)uVar29 +
            (ulonglong)CONCAT14(CARRY4(uVar31,uVar30) || CARRY4(uVar14,uVar16),uVar14 + uVar16);
    uVar37 = (uint)lVar3;
    uVar28 = (uint)((ulonglong)lVar3 >> 0x20);
    lVar11 = (ulonglong)uVar19 * (ulonglong)uVar33 + ((ulonglong)uVar13 * (ulonglong)uVar33 >> 0x20)
    ;
    uVar16 = (uint)((ulonglong)lVar11 >> 0x20);
    lVar3 = (ulonglong)uVar13 * (ulonglong)uVar18;
    uVar29 = (uint)((ulonglong)lVar3 >> 0x20);
    uVar14 = (uint)CARRY4((uint)lVar3,(uint)lVar11);
    uVar31 = uVar29 + uVar16;
    uVar33 = uVar31 + uVar14;
    lVar3 = (ulonglong)uVar19 * (ulonglong)uVar18;
    uVar30 = (uint)lVar3;
    uVar13 = uVar30 + uVar33;
    uVar19 = (int)((ulonglong)lVar3 >> 0x20) +
             (uint)(CARRY4(uVar29,uVar16) || CARRY4(uVar31,uVar14)) + (uint)CARRY4(uVar30,uVar33);
    uVar31 = uVar37 + uVar27;
    uVar16 = (uint)CARRY4(uVar37,uVar27);
    uVar14 = uVar28 + uVar20;
    uVar30 = uVar14 + uVar16;
    uVar16 = (uint)(CARRY4(uVar28,uVar20) || CARRY4(uVar14,uVar16));
    uVar27 = uVar22 + uVar16;
    uVar28 = uVar31 + uVar13;
    uVar14 = (uint)CARRY4(uVar31,uVar13);
    uVar31 = uVar30 + uVar19;
    iVar25 = uVar31 + uVar14;
    uVar14 = (uint)(CARRY4(uVar30,uVar19) || CARRY4(uVar31,uVar14));
    iVar23 = uVar27 + uVar14;
    uVar31 = (uint)(3 < uVar28);
    uVar30 = iVar25 - 1;
    uVar13 = uVar30 + uVar31;
    uVar31 = (uint)(iVar25 != 0 || CARRY4(uVar30,uVar31));
    uVar30 = iVar23 - 1;
    uVar19 = uVar30 + uVar31;
    uVar16 = (int)((ulonglong)uVar24 * (ulonglong)uVar18 >> 0x20) +
             (uint)(CARRY4(uVar32,uVar35) || CARRY4(uVar26,uVar15)) + (uint)CARRY4(uVar21,uVar36) +
             (uint)CARRY4(uVar22,uVar16) + (uint)CARRY4(uVar27,uVar14) + -1 +
             (uint)(iVar23 != 0 || CARRY4(uVar30,uVar31));
    uVar22 = uVar16 >> 0xd;
    uVar26 = uVar16 * 0x80000 | uVar19 >> 0xd;
    uVar20 = uVar19 * 0x80000 | uVar13 >> 0xd;
    uVar19 = uVar13 * 0x80000 | uVar28 - 4 >> 0xd;
    uVar14 = (uint)((ulonglong)uVar26 * (ulonglong)uVar19);
    uVar4 = (ulonglong)uVar20 * (ulonglong)uVar19;
    uVar24 = (uint)(uVar4 >> 0x20);
    uVar27 = (uint)((ulonglong)uVar19 * (ulonglong)uVar19 >> 0x20);
    uVar16 = (uint)((ulonglong)uVar19 * (ulonglong)uVar19);
    lVar3 = uVar4 + CONCAT44(uVar24,uVar27);
    lVar11 = lVar3 + (uVar4 & 0xffffffff);
    uVar18 = (uint)lVar11;
    uVar29 = (uint)((ulonglong)lVar11 >> 0x20);
    uVar31 = (uint)((ulonglong)uVar20 * (ulonglong)uVar20);
    uVar30 = uVar31 + uVar29;
    uVar13 = uVar30 + uVar14 * 2;
    uVar28 = uVar16 + uVar19;
    uVar16 = (uint)CARRY4(uVar16,uVar19);
    uVar15 = uVar18 + uVar20;
    uVar21 = uVar15 + uVar16;
    uVar16 = (uint)(CARRY4(uVar18,uVar20) || CARRY4(uVar15,uVar16));
    uVar15 = uVar13 + uVar26;
    uVar18 = uVar15 + uVar16;
    iVar25 = (int)((ulonglong)uVar20 * (ulonglong)uVar20 >> 0x20) +
             (uint)(CARRY4(uVar24 + CARRY4(uVar27,(uint)uVar4),uVar24) ||
                   CARRY4((uint)((ulonglong)lVar3 >> 0x20),(uint)CARRY4((uint)lVar3,(uint)uVar4))) +
             (uint)CARRY4(uVar31,uVar29) +
             uVar26 * uVar20 * 2 + (int)((ulonglong)uVar26 * (ulonglong)uVar19 >> 0x20) * 2 +
             uVar22 * uVar19 * 2 + (uint)CARRY4(uVar14,uVar14) + (uint)CARRY4(uVar30,uVar14 * 2) +
             uVar2 * -4 + uVar22 + (uint)(CARRY4(uVar13,uVar26) || CARRY4(uVar15,uVar16));
    uVar24 = uVar28 + uVar19;
    uVar2 = (uint)CARRY4(uVar28,uVar19);
    uVar16 = uVar21 + uVar20;
    uVar13 = uVar16 + uVar2;
    uVar2 = (uint)(CARRY4(uVar21,uVar20) || CARRY4(uVar16,uVar2));
    uVar31 = uVar18 + uVar26;
    uVar30 = uVar31 + uVar2;
    uVar16 = (uint)(0xfffffffe < uVar24);
    uVar15 = (uint)CARRY4(uVar13,uVar16);
    uVar14 = -(iVar25 >> 0x1f);
    param_1._8_4_ = uVar14 + uVar19;
    uVar14 = (uint)CARRY4(uVar14,uVar19);
    param_1._12_4_ = uVar20 + uVar14;
    uVar14 = (uint)CARRY4(uVar20,uVar14);
    in_stack_0000001c = uVar26 + uVar14;
    in_stack_00000020 =
         uVar12 * 0x8000 + 0x1fff8000 & 0xffff0000 | uVar22 + CARRY4(uVar26,uVar14) & 0xffff;
    if ((uVar30 + uVar15 == 0 && uVar24 == 0xffffffff) &&
        (uVar13 + uVar16 == 0 &&
        uVar22 + iVar25 + (uint)(CARRY4(uVar18,uVar26) || CARRY4(uVar31,uVar2)) +
        (uint)CARRY4(uVar30,uVar15) == 0)) goto LAB_0040e126;
    auVar5._4_4_ = in_stack_ffffff5c;
    auVar5._0_4_ = in_stack_ffffff58;
    auVar5._8_4_ = param_1._8_4_;
    auVar5._12_4_ = param_1._12_4_;
    auVar8._4_4_ = in_stack_00000020;
    auVar8._0_4_ = in_stack_0000001c;
    auVar8._8_8_ = 0;
    __addtf3((float16 *)&local_40,(float16)auVar5,(float16)auVar8);
    in_stack_0000001c = local_38;
    param_1._8_4_ = local_40;
    param_1._12_4_ = local_3c;
  }
  in_stack_00000020 = local_34;
LAB_0040e126:
  *(uint *)__return_storage_ptr__ = param_1._8_4_;
  *(uint *)((int)__return_storage_ptr__ + 4) = param_1._12_4_;
  *(uint *)((int)__return_storage_ptr__ + 8) = in_stack_0000001c;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = in_stack_00000020;
  return __return_storage_ptr__;
}

