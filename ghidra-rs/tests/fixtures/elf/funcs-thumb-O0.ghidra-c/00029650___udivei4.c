
/* WARNING: Type propagation algorithm not settling */

void __udivei4(u8 *q_p,u8 *u_p,u8 *v_p,usize bits)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint extraout_r0;
  int extraout_r1;
  int iVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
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
  uint auStack_4030 [2048];
  uint uStack_2030;
  uint local_202c [2050];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar3 = 1;
  }
  else {
    uVar3 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar3) {
      uVar3 = 8;
    }
  }
  uVar14 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar14 = uVar14 + 1;
  }
  uVar14 = (uVar14 + uVar3) - 1 & -uVar3 & 0xffff;
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg13(sp): +36]
                       Unresolved local var: u32[2049] un@[DW_OP_breg13(sp): +8228]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
  uVar3 = uVar14 >> 2;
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
  uVar10 = uVar3 - 1;
  uVar14 = *(uint *)(u_p + uVar10 * 4);
  if (uVar14 == 0) {
    uVar8 = uVar3;
    do {
      uVar5 = uVar8;
      if (uVar5 - 1 == 0) {
        return;
      }
      uVar14 = *(uint *)(u_p + uVar5 * 4 + -8);
      uVar8 = uVar5 - 1;
    } while (uVar14 == 0);
    iVar4 = *(int *)(v_p + uVar10 * 4);
    uVar8 = uVar5 - 2;
  }
  else {
    iVar4 = *(int *)(v_p + uVar10 * 4);
    uVar8 = uVar10;
  }
  if (iVar4 == 0) {
    do {
      uVar10 = uVar3;
      iVar4 = *(int *)(v_p + uVar10 * 4 + -8);
      uVar3 = uVar10 - 1;
    } while (iVar4 == 0);
    uVar10 = uVar10 - 2;
    if (uVar8 < uVar10) {
      return;
    }
  }
  else if (uVar8 < uVar10) {
    return;
  }
  iVar4 = LZCOUNT(iVar4);
  iVar15 = (0x20 - iVar4) * 0x4000000;
  uVar3 = iVar15 >> 0x1a;
  if (uVar10 != 0) {
    if ((int)uVar3 < 0) {
      uVar5 = uVar10;
      do {
                    /* Unresolved local var: bool is_shl@[???] */
        auStack_4030[uVar5 + 1] = *(int *)(v_p + uVar5 * 4) << iVar4;
        uVar5 = uVar5 - 1;
      } while (uVar5 != 0);
    }
    else {
      uVar5 = uVar10;
      uVar11 = *(uint *)(v_p + uVar10 * 4);
      do {
        uVar12 = *(uint *)(v_p + uVar5 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg9(r9)] */
        auStack_4030[uVar5 + 1] = uVar12 >> (uVar3 & 0xff) | uVar11 << iVar4;
        uVar5 = uVar5 - 1;
        uVar11 = uVar12;
      } while (uVar5 != 0);
    }
  }
  iVar7 = *(int *)v_p;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg9(r9)] */
  *(uint *)((int)local_202c + (uVar8 + 1) * 4) = uVar14 >> (uVar3 & 0xff) & ~(iVar15 >> 0x1f);
  auStack_4030[1] = iVar7 << iVar4;
  if (uVar8 != 0) {
    if ((int)uVar3 < 0) {
      uVar3 = uVar8;
      do {
                    /* Unresolved local var: bool is_shl@[???] */
        *(int *)((int)local_202c + uVar3 * 4) = *(int *)(u_p + uVar3 * 4) << iVar4;
        uVar3 = uVar3 - 1;
      } while (uVar3 != 0);
    }
    else {
      uVar5 = uVar8;
      do {
        uVar11 = *(uint *)(u_p + uVar5 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg9(r9)] */
        *(uint *)((int)local_202c + uVar5 * 4) = uVar11 >> (uVar3 & 0xff) | uVar14 << iVar4;
        uVar5 = uVar5 - 1;
        uVar14 = uVar11;
      } while (uVar5 != 0);
    }
  }
  local_202c[0] = *(int *)u_p << iVar4;
  uVar3 = auStack_4030[uVar10 + 1];
  iVar15 = (int)local_202c + (uVar8 - uVar10) * 4;
  iVar4 = uVar8 - uVar10;
  do {
    iVar2 = uVar10 + iVar4;
    auVar19 = VectorCopyLong(*(undefined8 *)((int)local_202c + iVar2 * 4),4,1);
    auVar20._8_8_ = DAT_00029a68;
    auVar20._0_8_ = DAT_00029a60;
    auVar20 = VectorShiftLeft(auVar19,auVar20,8,1);
    uVar18 = auVar20._0_8_ | auVar20._8_8_;
    uVar5 = (uint)uVar18;
    __aeabi_uldivmod();
    uVar14 = (uint)((ulonglong)uVar3 * (ulonglong)extraout_r0);
    uVar8 = uVar5 - uVar14;
    iVar7 = (int)(uVar18 >> 0x20) -
            (extraout_r1 * uVar3 + (int)((ulonglong)uVar3 * (ulonglong)extraout_r0 >> 0x20) +
            (uint)(uVar5 < uVar14));
    uVar14 = extraout_r0;
    iVar6 = extraout_r1;
    if (uVar10 == 0) {
      do {
        if (iVar6 == 0) break;
        bVar17 = uVar14 == 0;
        uVar14 = uVar14 - 1;
        iVar6 = iVar6 - (uint)bVar17;
        bVar17 = CARRY4(uVar8,uVar3);
        uVar8 = uVar8 + uVar3;
        iVar9 = iVar7 + (uint)bVar17;
        iVar7 = 0;
      } while (iVar9 == 0);
    }
    else {
      do {
        if ((iVar6 == 0) &&
           (uVar5 = (uint)((ulonglong)auStack_4030[uVar10] * (ulonglong)uVar14 >> 0x20),
           uVar5 < uVar8 ||
           uVar8 - uVar5 <
           (uint)((uint)((ulonglong)auStack_4030[uVar10] * (ulonglong)uVar14) <=
                 (&uStack_2030)[iVar2]))) {
          iVar6 = 0;
          break;
        }
        bVar17 = uVar14 == 0;
        uVar14 = uVar14 - 1;
        iVar6 = iVar6 - (uint)bVar17;
        bVar17 = CARRY4(uVar8,uVar3);
        uVar8 = uVar8 + uVar3;
        iVar9 = iVar7 + (uint)bVar17;
        iVar7 = 0;
      } while (iVar9 == 0);
    }
    iVar9 = 0;
    uVar8 = 0;
    iVar7 = 0;
    do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
      uVar16 = *(uint *)(iVar15 + iVar9 * 4);
      lVar1 = (ulonglong)auStack_4030[iVar9 + 1] * (ulonglong)uVar14;
      uVar5 = (uint)lVar1;
      uVar11 = iVar6 * auStack_4030[iVar9 + 1] + (int)((ulonglong)lVar1 >> 0x20);
      uVar12 = uVar8 + uVar5;
      iVar7 = iVar7 + (uint)CARRY4(uVar8,uVar5) + (uint)(uVar16 < uVar12);
      uVar5 = -iVar7;
      *(uint *)(iVar15 + iVar9 * 4) = uVar16 - uVar12;
      uVar8 = uVar11 + iVar7;
      iVar7 = -(((int)uVar5 >> 0x1f) + (uint)(uVar11 < uVar5));
      iVar9 = iVar9 + 1;
    } while (uVar10 + 1 != iVar9);
    uVar5 = *(uint *)((int)local_202c + (iVar2 + 1) * 4);
    *(uint *)((int)local_202c + (iVar2 + 1) * 4) = uVar5 - uVar8;
    *(uint *)(q_p + iVar4 * 4) = uVar14;
    if ((int)-(iVar7 + (uint)(uVar5 < uVar8)) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
      iVar7 = 0;
      *(uint *)(q_p + iVar4 * 4) = uVar14 - 1;
      uVar14 = 0;
      do {
                    /* Unresolved local var: u64 t2@[???] */
        uVar5 = *(uint *)(iVar15 + iVar7 * 4);
        uVar11 = auStack_4030[iVar7 + 1];
        uVar8 = uVar14 + uVar5;
        *(uint *)(iVar15 + iVar7 * 4) = uVar8 + uVar11;
        uVar14 = (uint)CARRY4(uVar14,uVar5) + (uint)CARRY4(uVar8,uVar11);
        iVar7 = iVar7 + 1;
      } while (uVar10 + 1 != iVar7);
      *(uint *)((int)local_202c + (iVar2 + 1) * 4) =
           *(int *)((int)local_202c + (iVar2 + 1) * 4) + uVar14;
    }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
    iVar15 = iVar15 + 0xfffffffc;
    bVar17 = iVar4 == 0;
    iVar4 = iVar4 + -1;
    if (bVar17) {
      return;
    }
  } while( true );
}

