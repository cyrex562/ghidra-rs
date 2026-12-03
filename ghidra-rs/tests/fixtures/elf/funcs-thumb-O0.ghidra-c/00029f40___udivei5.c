
/* WARNING: Type propagation algorithm not settling */

void __udivei5(u8 *q_p,u8 *u_p,u8 *v_p,usize bits)

{
  longlong lVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  uint extraout_r0;
  int extraout_r1;
  int iVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  u8 *puVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  bool bVar17;
  ulonglong uVar18;
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  uint in_stack_00000000;
  uint auStack_4030 [2048];
  uint uStack_2030;
  uint local_202c [2050];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (in_stack_00000000 == 0) {
    uVar9 = 1;
  }
  else {
    uVar9 = 1 << (0x20U - LZCOUNT(((in_stack_00000000 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) &
            0x1ffff;
    if (7 < uVar9) {
      uVar9 = 8;
    }
  }
  uVar14 = (in_stack_00000000 & 0xffff) >> 3;
  if ((in_stack_00000000 & 7) != 0) {
    uVar14 = uVar14 + 1;
  }
  uVar14 = (uVar14 + uVar9) - 1 & -uVar9 & 0xffff;
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg13(sp): +36]
                       Unresolved local var: u32[2049] un@[DW_OP_breg13(sp): +8228]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
  uVar9 = uVar14 >> 2;
  if (uVar14 != 0) {
    puVar13 = q_p;
    do {
      puVar13[0] = 0;
      puVar13[1] = 0;
      puVar13[2] = 0;
      puVar13[3] = 0;
      uVar14 = uVar14 - 4;
      puVar13 = puVar13 + 4;
    } while (uVar14 != 0);
  }
  uVar10 = uVar9 - 1;
  uVar14 = *(uint *)(u_p + uVar10 * 4);
  if (uVar14 == 0) {
    uVar7 = uVar9;
    do {
      uVar4 = uVar7;
      if (uVar4 - 1 == 0) {
        return;
      }
      uVar14 = *(uint *)(u_p + uVar4 * 4 + -8);
      uVar7 = uVar4 - 1;
    } while (uVar14 == 0);
    iVar3 = *(int *)(v_p + uVar10 * 4);
    uVar7 = uVar4 - 2;
  }
  else {
    iVar3 = *(int *)(v_p + uVar10 * 4);
    uVar7 = uVar10;
  }
  if (iVar3 == 0) {
    do {
      uVar10 = uVar9;
      iVar3 = *(int *)(v_p + uVar10 * 4 + -8);
      uVar9 = uVar10 - 1;
    } while (iVar3 == 0);
    uVar10 = uVar10 - 2;
    if (uVar7 < uVar10) {
      return;
    }
  }
  else if (uVar7 < uVar10) {
    return;
  }
  iVar3 = LZCOUNT(iVar3);
  iVar15 = (0x20 - iVar3) * 0x4000000;
  uVar9 = iVar15 >> 0x1a;
  if (uVar10 != 0) {
    if ((int)uVar9 < 0) {
      uVar4 = uVar10;
      do {
                    /* Unresolved local var: bool is_shl@[???] */
        auStack_4030[uVar4 + 1] = *(int *)(v_p + uVar4 * 4) << iVar3;
        uVar4 = uVar4 - 1;
      } while (uVar4 != 0);
    }
    else {
      uVar4 = uVar10;
      uVar11 = *(uint *)(v_p + uVar10 * 4);
      do {
        uVar12 = *(uint *)(v_p + uVar4 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg9(r9)] */
        auStack_4030[uVar4 + 1] = uVar12 >> (uVar9 & 0xff) | uVar11 << iVar3;
        uVar4 = uVar4 - 1;
        uVar11 = uVar12;
      } while (uVar4 != 0);
    }
  }
  iVar6 = *(int *)v_p;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg9(r9)] */
  *(uint *)((int)local_202c + (uVar7 + 1) * 4) = uVar14 >> (uVar9 & 0xff) & ~(iVar15 >> 0x1f);
  auStack_4030[1] = iVar6 << iVar3;
  if (uVar7 != 0) {
    if ((int)uVar9 < 0) {
      uVar9 = uVar7;
      do {
                    /* Unresolved local var: bool is_shl@[???] */
        *(int *)((int)local_202c + uVar9 * 4) = *(int *)(u_p + uVar9 * 4) << iVar3;
        uVar9 = uVar9 - 1;
      } while (uVar9 != 0);
    }
    else {
      uVar4 = uVar7;
      do {
        uVar11 = *(uint *)(u_p + uVar4 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg9(r9)] */
        *(uint *)((int)local_202c + uVar4 * 4) = uVar11 >> (uVar9 & 0xff) | uVar14 << iVar3;
        uVar4 = uVar4 - 1;
        uVar14 = uVar11;
      } while (uVar4 != 0);
    }
  }
  local_202c[0] = *(int *)u_p << iVar3;
  uVar9 = auStack_4030[uVar10 + 1];
  iVar15 = (int)local_202c + (uVar7 - uVar10) * 4;
  iVar3 = uVar7 - uVar10;
  do {
    iVar2 = uVar10 + iVar3;
    auVar19 = VectorCopyLong(*(undefined8 *)((int)local_202c + iVar2 * 4),4,1);
    auVar20._8_8_ = DAT_0002a358;
    auVar20._0_8_ = DAT_0002a350;
    auVar20 = VectorShiftLeft(auVar19,auVar20,8,1);
    uVar18 = auVar20._0_8_ | auVar20._8_8_;
    uVar4 = (uint)uVar18;
    __aeabi_uldivmod();
    uVar14 = (uint)((ulonglong)uVar9 * (ulonglong)extraout_r0);
    uVar7 = uVar4 - uVar14;
    iVar6 = (int)(uVar18 >> 0x20) -
            (extraout_r1 * uVar9 + (int)((ulonglong)uVar9 * (ulonglong)extraout_r0 >> 0x20) +
            (uint)(uVar4 < uVar14));
    uVar14 = extraout_r0;
    iVar5 = extraout_r1;
    if (uVar10 == 0) {
      do {
        if (iVar5 == 0) break;
        bVar17 = uVar14 == 0;
        uVar14 = uVar14 - 1;
        iVar5 = iVar5 - (uint)bVar17;
        bVar17 = CARRY4(uVar7,uVar9);
        uVar7 = uVar7 + uVar9;
        iVar8 = iVar6 + (uint)bVar17;
        iVar6 = 0;
      } while (iVar8 == 0);
    }
    else {
      do {
        if ((iVar5 == 0) &&
           (uVar4 = (uint)((ulonglong)auStack_4030[uVar10] * (ulonglong)uVar14 >> 0x20),
           uVar4 < uVar7 ||
           uVar7 - uVar4 <
           (uint)((uint)((ulonglong)auStack_4030[uVar10] * (ulonglong)uVar14) <=
                 (&uStack_2030)[iVar2]))) {
          iVar5 = 0;
          break;
        }
        bVar17 = uVar14 == 0;
        uVar14 = uVar14 - 1;
        iVar5 = iVar5 - (uint)bVar17;
        bVar17 = CARRY4(uVar7,uVar9);
        uVar7 = uVar7 + uVar9;
        iVar8 = iVar6 + (uint)bVar17;
        iVar6 = 0;
      } while (iVar8 == 0);
    }
    iVar8 = 0;
    uVar7 = 0;
    iVar6 = 0;
    do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
      uVar16 = *(uint *)(iVar15 + iVar8 * 4);
      lVar1 = (ulonglong)auStack_4030[iVar8 + 1] * (ulonglong)uVar14;
      uVar4 = (uint)lVar1;
      uVar11 = iVar5 * auStack_4030[iVar8 + 1] + (int)((ulonglong)lVar1 >> 0x20);
      uVar12 = uVar7 + uVar4;
      iVar6 = iVar6 + (uint)CARRY4(uVar7,uVar4) + (uint)(uVar16 < uVar12);
      uVar4 = -iVar6;
      *(uint *)(iVar15 + iVar8 * 4) = uVar16 - uVar12;
      uVar7 = uVar11 + iVar6;
      iVar6 = -(((int)uVar4 >> 0x1f) + (uint)(uVar11 < uVar4));
      iVar8 = iVar8 + 1;
    } while (uVar10 + 1 != iVar8);
    uVar4 = *(uint *)((int)local_202c + (iVar2 + 1) * 4);
    *(uint *)((int)local_202c + (iVar2 + 1) * 4) = uVar4 - uVar7;
    *(uint *)(q_p + iVar3 * 4) = uVar14;
    if ((int)-(iVar6 + (uint)(uVar4 < uVar7)) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
      iVar6 = 0;
      *(uint *)(q_p + iVar3 * 4) = uVar14 - 1;
      uVar14 = 0;
      do {
                    /* Unresolved local var: u64 t2@[???] */
        uVar4 = *(uint *)(iVar15 + iVar6 * 4);
        uVar11 = auStack_4030[iVar6 + 1];
        uVar7 = uVar14 + uVar4;
        *(uint *)(iVar15 + iVar6 * 4) = uVar7 + uVar11;
        uVar14 = (uint)CARRY4(uVar14,uVar4) + (uint)CARRY4(uVar7,uVar11);
        iVar6 = iVar6 + 1;
      } while (uVar10 + 1 != iVar6);
      *(uint *)((int)local_202c + (iVar2 + 1) * 4) =
           *(int *)((int)local_202c + (iVar2 + 1) * 4) + uVar14;
    }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
    iVar15 = iVar15 + 0xfffffffc;
    bVar17 = iVar3 == 0;
    iVar3 = iVar3 + -1;
    if (bVar17) {
      return;
    }
  } while( true );
}

