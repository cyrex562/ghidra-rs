
/* WARNING: Type propagation algorithm not settling */

void __umodei5(u8 *r_p,u8 *u_p,u8 *v_p,usize bits)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  uint extraout_r0;
  uint *puVar4;
  int extraout_r1;
  int iVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  uint *puVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  u8 *puVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  int iVar19;
  int iVar20;
  uint uVar21;
  bool bVar22;
  ulonglong uVar23;
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  uint in_stack_00000000;
  uint auStack_4030 [2048];
  uint uStack_2030;
  uint local_202c [2050];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (in_stack_00000000 == 0) {
    uVar10 = 1;
  }
  else {
    uVar10 = 1 << (0x20U - LZCOUNT(((in_stack_00000000 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) &
             0x1ffff;
    if (7 < uVar10) {
      uVar10 = 8;
    }
  }
  uVar17 = (in_stack_00000000 & 0xffff) >> 3;
  if ((in_stack_00000000 & 7) != 0) {
    uVar17 = uVar17 + 1;
  }
  uVar17 = (uVar17 + uVar10) - 1 & -uVar10 & 0xffff;
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg13(sp): +52]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
  uVar10 = uVar17 >> 2;
  if (uVar17 != 0) {
    uVar11 = uVar17;
    puVar15 = r_p;
    do {
      puVar15[0] = 0;
      puVar15[1] = 0;
      puVar15[2] = 0;
      puVar15[3] = 0;
      uVar11 = uVar11 - 4;
      puVar15 = puVar15 + 4;
    } while (uVar11 != 0);
  }
  uVar12 = uVar10 - 1;
  uVar11 = *(uint *)(u_p + uVar12 * 4);
  if (uVar11 == 0) {
    uVar7 = uVar10;
    do {
      uVar13 = uVar7;
      if (uVar13 - 1 == 0) {
        return;
      }
      uVar11 = *(uint *)(u_p + uVar13 * 4 + -8);
      uVar7 = uVar13 - 1;
    } while (uVar11 == 0);
    iVar16 = *(int *)(v_p + uVar12 * 4);
    uVar7 = uVar13 - 2;
  }
  else {
    iVar16 = *(int *)(v_p + uVar12 * 4);
    uVar7 = uVar12;
  }
  if (iVar16 == 0) {
    do {
      uVar12 = uVar10;
      iVar16 = *(int *)(v_p + uVar12 * 4 + -8);
      uVar10 = uVar12 - 1;
    } while (iVar16 == 0);
    uVar12 = uVar12 - 2;
  }
  if (uVar7 < uVar12) {
    if (uVar17 != 0) {
      uVar10 = 0;
      do {
        r_p[uVar10] = u_p[uVar10];
        uVar10 = uVar10 + 1;
      } while (uVar10 < uVar17);
    }
    return;
  }
  iVar20 = LZCOUNT(iVar16);
  iVar16 = (0x20 - iVar20) * 0x4000000;
  uVar10 = iVar16 >> 0x1a;
  if (uVar12 != 0) {
    if ((int)uVar10 < 0) {
      uVar17 = uVar12;
      do {
                    /* Unresolved local var: bool is_shl@[???] */
        auStack_4030[uVar17 + 1] = *(int *)(v_p + uVar17 * 4) << iVar20;
        uVar17 = uVar17 - 1;
      } while (uVar17 != 0);
    }
    else {
      uVar17 = uVar12;
      uVar13 = *(uint *)(v_p + uVar12 * 4);
      do {
        uVar3 = *(uint *)(v_p + uVar17 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
        auStack_4030[uVar17 + 1] = uVar3 >> (uVar10 & 0xff) | uVar13 << iVar20;
        uVar17 = uVar17 - 1;
        uVar13 = uVar3;
      } while (uVar17 != 0);
    }
  }
  iVar6 = *(int *)v_p;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): +12] */
  *(uint *)((int)local_202c + (uVar7 + 1) * 4) = uVar11 >> (uVar10 & 0xff) & ~(iVar16 >> 0x1f);
                    /* Unresolved local var: bool is_shl@[???] */
  auStack_4030[1] = iVar6 << iVar20;
  if (uVar7 != 0) {
    if ((int)uVar10 < 0) {
      uVar17 = uVar7;
      do {
                    /* Unresolved local var: bool is_shl@[???] */
        *(int *)((int)local_202c + uVar17 * 4) = *(int *)(u_p + uVar17 * 4) << iVar20;
        uVar17 = uVar17 - 1;
      } while (uVar17 != 0);
    }
    else {
      uVar17 = uVar7;
      do {
        uVar13 = *(uint *)(u_p + uVar17 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): +12] */
        *(uint *)((int)local_202c + uVar17 * 4) = uVar13 >> (uVar10 & 0xff) | uVar11 << iVar20;
        uVar17 = uVar17 - 1;
        uVar11 = uVar13;
      } while (uVar17 != 0);
    }
  }
  uVar17 = auStack_4030[uVar12 + 1];
  local_202c[0] = *(int *)u_p << iVar20;
  iVar6 = (int)local_202c + (uVar7 - uVar12) * 4;
  iVar19 = uVar12 + 1;
  iVar16 = uVar7 - uVar12;
  do {
    iVar2 = uVar12 + iVar16;
    auVar24 = VectorCopyLong(*(undefined8 *)((int)local_202c + iVar2 * 4),4,1);
    auVar25._8_8_ = DAT_00029f38;
    auVar25._0_8_ = DAT_00029f30;
    auVar25 = VectorShiftLeft(auVar24,auVar25,8,1);
    uVar23 = auVar25._0_8_ | auVar25._8_8_;
    uVar13 = (uint)uVar23;
    __aeabi_uldivmod();
    uVar11 = (uint)((ulonglong)uVar17 * (ulonglong)extraout_r0);
    uVar7 = uVar13 - uVar11;
    iVar14 = (int)(uVar23 >> 0x20) -
             (extraout_r1 * uVar17 + (int)((ulonglong)uVar17 * (ulonglong)extraout_r0 >> 0x20) +
             (uint)(uVar13 < uVar11));
    uVar11 = extraout_r0;
    iVar5 = extraout_r1;
    if (uVar12 == 0) {
      do {
        if (iVar5 == 0) break;
        bVar22 = uVar11 == 0;
        uVar11 = uVar11 - 1;
        iVar5 = iVar5 - (uint)bVar22;
        bVar22 = CARRY4(uVar7,uVar17);
        uVar7 = uVar7 + uVar17;
        iVar8 = iVar14 + (uint)bVar22;
        iVar14 = 0;
      } while (iVar8 == 0);
    }
    else {
      do {
        if ((iVar5 == 0) &&
           (uVar13 = (uint)((ulonglong)auStack_4030[uVar12] * (ulonglong)uVar11 >> 0x20),
           uVar13 < uVar7 ||
           uVar7 - uVar13 <
           (uint)((uint)((ulonglong)auStack_4030[uVar12] * (ulonglong)uVar11) <=
                 (&uStack_2030)[iVar2]))) {
          iVar5 = 0;
          break;
        }
        bVar22 = uVar11 == 0;
        uVar11 = uVar11 - 1;
        iVar5 = iVar5 - (uint)bVar22;
        bVar22 = CARRY4(uVar7,uVar17);
        uVar7 = uVar7 + uVar17;
        iVar8 = iVar14 + (uint)bVar22;
        iVar14 = 0;
      } while (iVar8 == 0);
    }
    iVar8 = 0;
    uVar7 = 0;
    iVar14 = 0;
    do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
      uVar21 = *(uint *)(iVar6 + iVar8 * 4);
      lVar1 = (ulonglong)auStack_4030[iVar8 + 1] * (ulonglong)uVar11;
      uVar13 = (uint)lVar1;
      uVar3 = iVar5 * auStack_4030[iVar8 + 1] + (int)((ulonglong)lVar1 >> 0x20);
      uVar18 = uVar7 + uVar13;
      iVar14 = iVar14 + (uint)CARRY4(uVar7,uVar13) + (uint)(uVar21 < uVar18);
      uVar13 = -iVar14;
      *(uint *)(iVar6 + iVar8 * 4) = uVar21 - uVar18;
      uVar7 = uVar3 + iVar14;
      iVar14 = -(((int)uVar13 >> 0x1f) + (uint)(uVar3 < uVar13));
      iVar8 = iVar8 + 1;
    } while (iVar19 != iVar8);
    uVar11 = *(uint *)((int)local_202c + (iVar2 + 1) * 4);
    *(uint *)((int)local_202c + (iVar2 + 1) * 4) = uVar11 - uVar7;
    if (0x7fffffff < -(iVar14 + (uint)(uVar11 < uVar7))) {
      uVar11 = 0;
      iVar14 = 0;
      do {
                    /* Unresolved local var: u64 carry2@[???]
                       Unresolved local var: u64 t2@[???] */
        uVar13 = *(uint *)(iVar6 + iVar14 * 4);
        uVar3 = auStack_4030[iVar14 + 1];
        uVar7 = uVar11 + uVar13;
        *(uint *)(iVar6 + iVar14 * 4) = uVar7 + uVar3;
        uVar11 = (uint)CARRY4(uVar11,uVar13) + (uint)CARRY4(uVar7,uVar3);
        iVar14 = iVar14 + 1;
      } while (iVar19 != iVar14);
      *(uint *)((int)local_202c + (iVar2 + 1) * 4) =
           *(int *)((int)local_202c + (iVar2 + 1) * 4) + uVar11;
    }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
    iVar6 = iVar6 + 0xfffffffc;
    bVar22 = iVar16 == 0;
    iVar16 = iVar16 + -1;
    if (bVar22) {
      if ((int)uVar10 < 0) {
        puVar4 = (uint *)r_p;
        puVar9 = local_202c;
        do {
          iVar19 = iVar19 + -1;
                    /* Unresolved local var: bool is_shl@[???] */
          *puVar4 = *puVar9 >> iVar20;
          puVar4 = puVar4 + 1;
          puVar9 = puVar9 + 1;
        } while (iVar19 != 0);
      }
      else {
        iVar16 = uVar12 + 1;
        puVar4 = (uint *)((int)local_202c + 4);
        puVar9 = (uint *)r_p;
        do {
          uVar17 = *puVar4;
          iVar16 = iVar16 + -1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg5(r5)] */
          *puVar9 = uVar17 << (uVar10 & 0xff) | local_202c[0] >> iVar20;
          puVar4 = puVar4 + 1;
          puVar9 = puVar9 + 1;
          local_202c[0] = uVar17;
        } while (iVar16 != 0);
      }
                    /* Unresolved local var: bool is_shl@[???] */
      *(uint *)(r_p + uVar12 * 4) = *(uint *)((int)local_202c + uVar12 * 4) >> iVar20;
      return;
    }
  } while( true );
}

