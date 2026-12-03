
void __sqrtx(compiler_rt_f80__struct_2_Abi x)

{
  short sVar1;
  short sVar2;
  ushort uVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  compiler_rt_f80__struct_2_Abi b;
  compiler_rt_f80__struct_2_Abi b_00;
  compiler_rt_f80__struct_2_Abi b_01;
  uint *puVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  int iVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  bool bVar28;
  f80 in_q0;
  f80 in_q1;
  compiler_rt_f80__struct_2_Abi a;
  compiler_rt_f80__struct_2_Abi a_00;
  compiler_rt_f80__struct_2_Abi a_01;
  uint in_stack_00000000;
  uint local_68;
  uint local_64;
  ushort local_60;
  uint local_58;
  uint local_54;
  undefined2 local_50;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  local_54 = x._12_4_;
  local_58 = x._8_4_;
  puVar8 = (uint *)x.mantissa;
                    /* Unresolved local var: u80 ix@[???]
                       Unresolved local var: u80 top@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} r@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} s@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} d@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} u@[???]
                       Unresolved local var: u80 m@[???]
                       Unresolved local var: u80 d1@[???]
                       Unresolved local var: u80 d2@[???]
                       Unresolved local var: f80 y@[???] */
  uVar12 = (in_stack_00000000 & 0xffff) - 0x7fff;
  uVar18 = in_stack_00000000 & 0xffff;
  uVar15 = 0xffff8002;
  if (uVar12 < 0xffff8002) {
    if ((local_58 == 0 && uVar18 == 0x8000) && local_54 == 0) goto LAB_00034718;
    uVar14 = 0;
    if ((local_58 != 0 || uVar18 != 0) || local_54 != 0) {
      uVar12 = 0x7fff;
      uVar14 = local_58 | uVar18 ^ 0x7fff;
      uVar15 = local_54 ^ 0x80000000;
    }
    if ((local_58 == 0 && uVar18 == 0) && local_54 == 0 || uVar14 == 0 && uVar15 == 0)
    goto LAB_00034718;
    if (uVar12 < uVar18 ||
        uVar18 - uVar12 <
        (uint)(0x80000000 < local_54 || local_54 + 0x80000000 < (uint)(local_58 != 0))) {
      a.mantissa._0_4_ = &local_48;
      b._8_4_ = local_58;
      b.mantissa = (ulonglong)uVar18;
      b._12_4_ = local_54;
      a.mantissa._4_4_ = uVar12;
      a._8_8_ = x._8_8_;
      __subxf3(a,b);
      a_00._12_4_ = local_44;
      a_00._8_4_ = local_48;
      a_00.mantissa._0_4_ = &local_38;
      b_00.mantissa._4_4_ = local_3c;
      b_00.mantissa._0_4_ = local_40;
      b_00._8_8_ = 0;
      a_00.mantissa._4_4_ = local_3c;
      __divxf3(a_00,b_00);
      uVar18 = (uint)local_30;
      local_54 = local_34;
      local_58 = local_38;
      goto LAB_00034718;
    }
    a_01.mantissa._0_4_ = &local_68;
    b_01._4_8_ = 0;
    b_01.mantissa._0_4_ = uVar18;
    b_01._12_4_ = 0x80000000;
    a_01.mantissa._4_4_ = 0x80000000;
    a_01._8_8_ = x._8_8_;
    __mulxf3(a_01,b_01);
    uVar18 = local_60 - 0x3f;
    local_54 = local_64;
    local_58 = local_68;
  }
  uVar12 = local_54 << 0xf | local_58 >> 0x11;
  bVar28 = (uVar18 & 1) == 0;
  uVar15 = local_54 >> 0x11;
  if (bVar28) {
    uVar15 = local_54 >> 0x10;
  }
  uVar14 = local_58 << 0xf;
  if (bVar28) {
    uVar12 = local_54 << 0x10 | local_58 >> 0x10;
    uVar14 = local_58 << 0x10;
  }
  uVar3 = *(ushort *)
           (DAT_00034808 + 0x342ec + ((local_54 & 0x7fffffff) >> 0x19 | (uVar18 & 1) << 6) * 2);
  uVar19 = uVar12 >> 0x10 | uVar15 << 0x10;
  uVar9 = uVar14 >> 0x10 | uVar12 << 0x10;
  uVar16 = (int)((ulonglong)
                 (0xc0000000 -
                 (int)((ulonglong)uVar3 * 0x10000 *
                       ((ulonglong)uVar3 * 0x10000 * (ulonglong)uVar19 >> 0x20) >> 0x20)) *
                 (ulonglong)uVar3 * 0x10000 >> 0x20) << 1;
  uVar4 = (ulonglong)uVar19 * (ulonglong)uVar16 + ((ulonglong)uVar9 * (ulonglong)uVar16 >> 0x20);
  uVar10 = (uint)(uVar4 >> 0x20);
  lVar5 = (ulonglong)uVar16 * (ulonglong)uVar10 + ((ulonglong)uVar16 * (uVar4 & 0xffffffff) >> 0x20)
  ;
  iVar20 = (int)lVar5;
  uVar19 = -iVar20;
  uVar13 = 0xc0000000 - ((int)((ulonglong)lVar5 >> 0x20) + (uint)(iVar20 != 0));
  lVar5 = (ulonglong)uVar19 * (ulonglong)uVar10 + ((ulonglong)uVar19 * (uVar4 & 0xffffffff) >> 0x20)
  ;
  uVar17 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar6 = (ulonglong)uVar13 * (uVar4 & 0xffffffff);
  uVar23 = (uint)((ulonglong)lVar6 >> 0x20);
  bVar28 = CARRY4((uint)lVar6,(uint)lVar5);
  uVar4 = ((ulonglong)uVar13 * (ulonglong)uVar10 +
          (ulonglong)
          CONCAT14(CARRY4(uVar17,uVar23) || CARRY4(uVar17 + uVar23,(uint)bVar28),
                   uVar17 + uVar23 + (uint)bVar28)) * 2;
  uVar10 = (uint)(uVar4 >> 0x20);
  uVar7 = ((ulonglong)uVar16 * (ulonglong)uVar13 + ((ulonglong)uVar16 * (ulonglong)uVar19 >> 0x20))
          * 2;
  uVar13 = (uint)(uVar7 >> 0x20);
  lVar5 = (uVar7 & 0xffffffff) * (ulonglong)uVar10 +
          ((uVar7 & 0xffffffff) * (uVar4 & 0xffffffff) >> 0x20);
  uVar16 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar6 = (ulonglong)uVar13 * (uVar4 & 0xffffffff);
  uVar19 = (uint)((ulonglong)lVar6 >> 0x20);
  bVar28 = CARRY4((uint)lVar6,(uint)lVar5);
  lVar5 = (ulonglong)uVar13 * (ulonglong)uVar10 +
          (ulonglong)
          CONCAT14(CARRY4(uVar16,uVar19) || CARRY4(uVar16 + uVar19,(uint)bVar28),
                   uVar16 + uVar19 + (uint)bVar28);
  iVar20 = (int)lVar5;
  uVar16 = -iVar20;
  lVar6 = (ulonglong)uVar16 * (ulonglong)uVar13 + ((ulonglong)uVar16 * (uVar7 & 0xffffffff) >> 0x20)
  ;
  uVar10 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar16 = 0xc0000000 - ((int)((ulonglong)lVar5 >> 0x20) + (uint)(iVar20 != 0));
  lVar5 = (ulonglong)uVar16 * (uVar7 & 0xffffffff);
  uVar19 = (uint)((ulonglong)lVar5 >> 0x20);
  bVar28 = CARRY4((uint)lVar5,(uint)lVar6);
  uVar4 = (ulonglong)uVar16 * (ulonglong)uVar13 +
          (ulonglong)
          CONCAT14(CARRY4(uVar10,uVar19) || CARRY4(uVar10 + uVar19,(uint)bVar28),
                   uVar10 + uVar19 + (uint)bVar28);
                    /* Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 alo@[???]
                       Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 blo@[???] */
  uVar7 = uVar4 & 0x7fffffff7fffffff;
  uVar13 = (uint)(uVar7 >> 0x37);
  uVar17 = (uint)uVar7 >> 0x17 | (int)(uVar4 * 2 >> 0x20) << 8;
  lVar5 = (ulonglong)uVar14 * (ulonglong)uVar13 + ((ulonglong)uVar14 * (ulonglong)uVar17 >> 0x20) +
          (ulonglong)(uVar12 & 0xff) * (ulonglong)uVar17;
  uVar3 = (ushort)(uVar7 >> 0x37);
  uVar16 = (int)(short)uVar3 * (int)(short)(uVar12 & 0xff) + (int)((ulonglong)lVar5 >> 0x20);
  uVar10 = uVar12 >> 8 | uVar15 << 0x18;
  uVar24 = (uint)((ulonglong)uVar10 * (ulonglong)uVar17);
  uVar21 = (uint)lVar5 >> 8 | uVar16 * 0x1000000;
  lVar5 = (ulonglong)(uVar15 >> 8) * (ulonglong)uVar17 +
          (ulonglong)uVar10 * (ulonglong)uVar13 + ((ulonglong)uVar10 * (ulonglong)uVar17 >> 0x20);
  uVar19 = (uint)lVar5;
  uVar26 = uVar21 + uVar24;
  uVar16 = (uVar16 & 0xffff) >> 8;
  uVar25 = uVar16 + uVar19 + (uint)CARRY4(uVar21,uVar24);
  sVar2 = (short)(uVar15 >> 8);
  uVar12 = (uint)uVar4 << 0x11;
  uVar22 = ((uint)uVar4 & 0x7fffff) >> 0xf;
  lVar6 = (ulonglong)uVar10 * (ulonglong)uVar22 + ((ulonglong)uVar10 * (ulonglong)uVar12 >> 0x20) +
          (ulonglong)(uVar15 >> 8) * (ulonglong)uVar12;
  uVar15 = (int)(short)uVar22 * (int)sVar2 + (int)((ulonglong)lVar6 >> 0x20);
  uVar10 = (uint)lVar6 >> 8 | uVar15 * 0x1000000;
  uVar27 = uVar26 + uVar10;
  uVar15 = (uVar15 & 0xffff) >> 8;
  uVar23 = uVar25 + uVar15 + (uint)CARRY4(uVar26,uVar10);
  uVar16 = (int)(short)uVar3 * (int)sVar2 + (int)((ulonglong)lVar5 >> 0x20) +
           (uint)(CARRY4(uVar16,uVar19) || CARRY4(uVar16 + uVar19,(uint)CARRY4(uVar21,uVar24))) +
           (uint)(CARRY4(uVar25,uVar15) || CARRY4(uVar25 + uVar15,(uint)CARRY4(uVar26,uVar10)));
                    /* Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 alo@[???] */
  uVar21 = uVar23 >> 8 | uVar16 * 0x1000000;
  uVar16 = uVar16 & 0xffff;
  uVar15 = uVar16 >> 8;
  lVar5 = (ulonglong)uVar12 * (ulonglong)uVar15 + ((ulonglong)uVar12 * (ulonglong)uVar21 >> 0x20) +
          (ulonglong)uVar22 * (ulonglong)uVar21;
  sVar2 = (short)(uVar16 >> 8);
  uVar12 = (int)sVar2 * (int)(short)uVar22 + (int)((ulonglong)lVar5 >> 0x20);
  uVar22 = (uint)lVar5 >> 8 | uVar12 * 0x1000000;
  uVar25 = (uint)((ulonglong)uVar17 * (ulonglong)uVar21);
  lVar5 = (ulonglong)uVar13 * (ulonglong)uVar21 +
          (ulonglong)uVar17 * (ulonglong)uVar15 + ((ulonglong)uVar17 * (ulonglong)uVar21 >> 0x20);
  uVar10 = (uint)lVar5;
  uVar24 = uVar25 + uVar22;
  uVar12 = (uVar12 & 0xffff) >> 8;
  uVar26 = uVar10 + uVar12 + (uint)CARRY4(uVar25,uVar22);
  uVar23 = uVar23 & 0xff;
  lVar6 = (ulonglong)uVar17 * (ulonglong)uVar23 + ((ulonglong)uVar17 * (ulonglong)uVar27 >> 0x20) +
          (ulonglong)uVar13 * (ulonglong)uVar27;
  uVar16 = (int)(short)uVar23 * (int)(short)uVar3 + (int)((ulonglong)lVar6 >> 0x20);
  uVar13 = (uint)lVar6 >> 8 | uVar16 * 0x1000000;
  iVar11 = uVar24 + uVar13;
                    /* Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 blo@[???]
                       Unresolved local var: u80 alo@[???] */
  uVar16 = (uVar16 & 0xffff) >> 8;
  iVar20 = uVar26 + uVar16 + (uint)CARRY4(uVar24,uVar13);
  uVar19 = -(iVar20 + (uint)(iVar11 != 0));
  iVar20 = (int)sVar2 * (int)(short)uVar3 + (int)((ulonglong)lVar5 >> 0x20) +
           (uint)(CARRY4(uVar10,uVar12) || CARRY4(uVar10 + uVar12,(uint)CARRY4(uVar25,uVar22))) +
           (uint)(CARRY4(uVar26,uVar16) || CARRY4(uVar26 + uVar16,(uint)CARRY4(uVar24,uVar13))) +
           (uint)((uint)(iVar11 == 0) <= (uint)-iVar20);
  uVar10 = 0xc000U - iVar20 & 0xffff;
  uVar16 = uVar19 >> 8 | iVar20 * -0x1000000;
  uVar12 = uVar10 >> 8;
  uVar24 = (uint)((ulonglong)uVar21 * (ulonglong)uVar16);
  lVar5 = (ulonglong)uVar21 * (ulonglong)uVar12 + ((ulonglong)uVar21 * (ulonglong)uVar16 >> 0x20) +
          (ulonglong)uVar15 * (ulonglong)uVar16;
  uVar13 = (uint)lVar5;
  lVar6 = (ulonglong)uVar27 * (ulonglong)uVar12 + ((ulonglong)uVar27 * (ulonglong)uVar16 >> 0x20) +
          (ulonglong)uVar23 * (ulonglong)uVar16;
  sVar1 = (short)(uVar10 >> 8);
  uVar12 = (int)sVar1 * (int)(short)uVar23 + (int)((ulonglong)lVar6 >> 0x20);
  uVar16 = (uint)lVar6 >> 8 | uVar12 * 0x1000000;
  uVar22 = uVar24 + uVar16;
  uVar12 = (uVar12 & 0xffff) >> 8;
  uVar17 = uVar13 + uVar12 + (uint)CARRY4(uVar24,uVar16);
  uVar19 = uVar19 & 0xff;
  lVar6 = (ulonglong)uVar21 * (ulonglong)uVar19 +
          ((ulonglong)uVar21 * (ulonglong)(uint)-iVar11 >> 0x20) +
          (ulonglong)uVar15 * (ulonglong)(uint)-iVar11;
  uVar15 = (int)(short)uVar19 * (int)sVar2 + (int)((ulonglong)lVar6 >> 0x20);
                    /* Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 bhi@[???] */
  uVar19 = (uint)lVar6 >> 8 | uVar15 * 0x1000000;
  uVar10 = uVar22 + uVar19;
  uVar15 = (uVar15 & 0xffff) >> 8;
  uVar23 = uVar17 + uVar15 + (uint)CARRY4(uVar22,uVar19);
  uVar21 = uVar23 - (3 >= uVar10);
  uVar17 = ((int)sVar1 * (int)sVar2 + (int)((ulonglong)lVar5 >> 0x20) +
            (uint)(CARRY4(uVar13,uVar12) || CARRY4(uVar13 + uVar12,(uint)CARRY4(uVar24,uVar16))) +
           (uint)(CARRY4(uVar17,uVar15) || CARRY4(uVar17 + uVar15,(uint)CARRY4(uVar22,uVar19)))) -
           (uint)(uVar23 == 0 && (3 < uVar10) <= uVar23);
  uVar16 = uVar10 - 4 >> 0xe | uVar21 * 0x40000;
  uVar19 = uVar21 >> 0xe | uVar17 * 0x40000;
  uVar17 = uVar17 & 0xffff;
  uVar23 = uVar21 >> 0x16 | uVar17 << 10;
  uVar12 = uVar21 >> 0xe & 0xff;
  lVar5 = (ulonglong)uVar23 * (ulonglong)uVar16;
  uVar10 = (uint)lVar5;
  uVar22 = uVar19 + uVar14 * -0x10000;
  uVar15 = uVar10 * 0x200;
  uVar26 = uVar22 + uVar15;
  uVar25 = (uint)((ulonglong)uVar16 * (ulonglong)uVar16);
  lVar6 = (ulonglong)uVar16 * (ulonglong)uVar12 + ((ulonglong)uVar16 * (ulonglong)uVar16 >> 0x20) +
          (ulonglong)uVar16 * (ulonglong)uVar12;
  uVar13 = (uint)lVar6;
  uVar21 = uVar16 + uVar25;
  uVar24 = uVar26 + uVar13 + (uint)CARRY4(uVar16,uVar25);
  uVar9 = ((uVar17 >> 0xe) - (uVar9 + (uVar19 < uVar14 * 0x10000))) +
          (uVar10 >> 0x17 | (uVar19 * uVar23 + (int)((ulonglong)lVar5 >> 0x20)) * 0x200) +
          (uint)CARRY4(uVar22,uVar15) +
          (int)(short)uVar12 * (int)(short)uVar12 + (int)((ulonglong)lVar6 >> 0x20) +
          (uint)(CARRY4(uVar26,uVar13) || CARRY4(uVar26 + uVar13,(uint)CARRY4(uVar16,uVar25)));
  uVar15 = (uVar9 & 0xffff) >> 0xf;
  local_58 = uVar16 + uVar15;
  uVar12 = uVar16 + uVar21;
  uVar14 = uVar19 + uVar24 + (uint)CARRY4(uVar16,uVar21);
  local_54 = uVar19 + CARRY4(uVar16,uVar15) | 0x80000000;
  uVar15 = (uVar17 >> 0xe) + uVar9 +
           (uint)(CARRY4(uVar19,uVar24) || CARRY4(uVar19 + uVar24,(uint)CARRY4(uVar16,uVar21))) +
           (uint)CARRY4(uVar14,(uint)(0xfffffffe < uVar12));
  uVar16 = (uVar18 >> 1) + 0x1fff + (uint)(0x7fffffff < uVar18 << 0x1f);
  uVar18 = uVar16 & 0xffff;
  if ((uVar12 != 0xffffffff || (uVar15 & 0xffff) != 0) || uVar14 + (0xfffffffe < uVar12) != 0) {
                    /* Unresolved local var: u80 tiny@[???]
                       Unresolved local var: f80 t@[???] */
    local_44 = 0x80000000;
    local_48 = 0;
    local_40 = CONCAT22(local_40._2_2_,(ushort)uVar15 ^ (ushort)uVar9) & 0xffff8000 | 1;
    local_50 = (undefined2)uVar16;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    uVar18 = (uint)local_30;
    local_54 = local_34;
    local_58 = local_38;
  }
LAB_00034718:
  *puVar8 = local_58;
  puVar8[1] = local_54;
  *(short *)(puVar8 + 2) = (short)uVar18;
  return;
}

