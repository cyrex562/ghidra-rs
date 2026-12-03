
/* WARNING: Type propagation algorithm not settling */

void __umodei4(u8 *r_p,u8 *u_p,u8 *v_p,usize bits)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint extraout_r0;
  uint *puVar5;
  int extraout_r1;
  int iVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  uint *puVar10;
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
  uVar17 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar17 = uVar17 + 1;
  }
  uVar17 = (uVar17 + uVar3) - 1 & -uVar3 & 0xffff;
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg13(sp): +52]
                       Unresolved local var: u32[2049] un@[???]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
  uVar3 = uVar17 >> 2;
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
  uVar12 = uVar3 - 1;
  uVar11 = *(uint *)(u_p + uVar12 * 4);
  if (uVar11 == 0) {
    uVar8 = uVar3;
    do {
      uVar13 = uVar8;
      if (uVar13 - 1 == 0) {
        return;
      }
      uVar11 = *(uint *)(u_p + uVar13 * 4 + -8);
      uVar8 = uVar13 - 1;
    } while (uVar11 == 0);
    iVar16 = *(int *)(v_p + uVar12 * 4);
    uVar8 = uVar13 - 2;
  }
  else {
    iVar16 = *(int *)(v_p + uVar12 * 4);
    uVar8 = uVar12;
  }
  if (iVar16 == 0) {
    do {
      uVar12 = uVar3;
      iVar16 = *(int *)(v_p + uVar12 * 4 + -8);
      uVar3 = uVar12 - 1;
    } while (iVar16 == 0);
    uVar12 = uVar12 - 2;
  }
  if (uVar8 < uVar12) {
    if (uVar17 != 0) {
      uVar3 = 0;
      do {
        r_p[uVar3] = u_p[uVar3];
        uVar3 = uVar3 + 1;
      } while (uVar3 < uVar17);
    }
    return;
  }
  iVar20 = LZCOUNT(iVar16);
  iVar16 = (0x20 - iVar20) * 0x4000000;
  uVar3 = iVar16 >> 0x1a;
  if (uVar12 != 0) {
    if ((int)uVar3 < 0) {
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
        uVar4 = *(uint *)(v_p + uVar17 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
        auStack_4030[uVar17 + 1] = uVar4 >> (uVar3 & 0xff) | uVar13 << iVar20;
        uVar17 = uVar17 - 1;
        uVar13 = uVar4;
      } while (uVar17 != 0);
    }
  }
  iVar7 = *(int *)v_p;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): +12] */
  *(uint *)((int)local_202c + (uVar8 + 1) * 4) = uVar11 >> (uVar3 & 0xff) & ~(iVar16 >> 0x1f);
                    /* Unresolved local var: bool is_shl@[???] */
  auStack_4030[1] = iVar7 << iVar20;
  if (uVar8 != 0) {
    if ((int)uVar3 < 0) {
      uVar17 = uVar8;
      do {
                    /* Unresolved local var: bool is_shl@[???] */
        *(int *)((int)local_202c + uVar17 * 4) = *(int *)(u_p + uVar17 * 4) << iVar20;
        uVar17 = uVar17 - 1;
      } while (uVar17 != 0);
    }
    else {
      uVar17 = uVar8;
      do {
        uVar13 = *(uint *)(u_p + uVar17 * 4 + -4);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_breg13(sp): +12] */
        *(uint *)((int)local_202c + uVar17 * 4) = uVar13 >> (uVar3 & 0xff) | uVar11 << iVar20;
        uVar17 = uVar17 - 1;
        uVar11 = uVar13;
      } while (uVar17 != 0);
    }
  }
  uVar17 = auStack_4030[uVar12 + 1];
  local_202c[0] = *(int *)u_p << iVar20;
  iVar7 = (int)local_202c + (uVar8 - uVar12) * 4;
  iVar19 = uVar12 + 1;
  iVar16 = uVar8 - uVar12;
  do {
    iVar2 = uVar12 + iVar16;
    auVar24 = VectorCopyLong(*(undefined8 *)((int)local_202c + iVar2 * 4),4,1);
    auVar25._8_8_ = DAT_0002a828;
    auVar25._0_8_ = DAT_0002a820;
    auVar25 = VectorShiftLeft(auVar24,auVar25,8,1);
    uVar23 = auVar25._0_8_ | auVar25._8_8_;
    uVar13 = (uint)uVar23;
    __aeabi_uldivmod();
    uVar11 = (uint)((ulonglong)uVar17 * (ulonglong)extraout_r0);
    uVar8 = uVar13 - uVar11;
    iVar14 = (int)(uVar23 >> 0x20) -
             (extraout_r1 * uVar17 + (int)((ulonglong)uVar17 * (ulonglong)extraout_r0 >> 0x20) +
             (uint)(uVar13 < uVar11));
    uVar11 = extraout_r0;
    iVar6 = extraout_r1;
    if (uVar12 == 0) {
      do {
        if (iVar6 == 0) break;
        bVar22 = uVar11 == 0;
        uVar11 = uVar11 - 1;
        iVar6 = iVar6 - (uint)bVar22;
        bVar22 = CARRY4(uVar8,uVar17);
        uVar8 = uVar8 + uVar17;
        iVar9 = iVar14 + (uint)bVar22;
        iVar14 = 0;
      } while (iVar9 == 0);
    }
    else {
      do {
        if ((iVar6 == 0) &&
           (uVar13 = (uint)((ulonglong)auStack_4030[uVar12] * (ulonglong)uVar11 >> 0x20),
           uVar13 < uVar8 ||
           uVar8 - uVar13 <
           (uint)((uint)((ulonglong)auStack_4030[uVar12] * (ulonglong)uVar11) <=
                 (&uStack_2030)[iVar2]))) {
          iVar6 = 0;
          break;
        }
        bVar22 = uVar11 == 0;
        uVar11 = uVar11 - 1;
        iVar6 = iVar6 - (uint)bVar22;
        bVar22 = CARRY4(uVar8,uVar17);
        uVar8 = uVar8 + uVar17;
        iVar9 = iVar14 + (uint)bVar22;
        iVar14 = 0;
      } while (iVar9 == 0);
    }
    iVar9 = 0;
    uVar8 = 0;
    iVar14 = 0;
    do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
      uVar21 = *(uint *)(iVar7 + iVar9 * 4);
      lVar1 = (ulonglong)auStack_4030[iVar9 + 1] * (ulonglong)uVar11;
      uVar13 = (uint)lVar1;
      uVar4 = iVar6 * auStack_4030[iVar9 + 1] + (int)((ulonglong)lVar1 >> 0x20);
      uVar18 = uVar8 + uVar13;
      iVar14 = iVar14 + (uint)CARRY4(uVar8,uVar13) + (uint)(uVar21 < uVar18);
      uVar13 = -iVar14;
      *(uint *)(iVar7 + iVar9 * 4) = uVar21 - uVar18;
      uVar8 = uVar4 + iVar14;
      iVar14 = -(((int)uVar13 >> 0x1f) + (uint)(uVar4 < uVar13));
      iVar9 = iVar9 + 1;
    } while (iVar19 != iVar9);
    uVar11 = *(uint *)((int)local_202c + (iVar2 + 1) * 4);
    *(uint *)((int)local_202c + (iVar2 + 1) * 4) = uVar11 - uVar8;
    if (0x7fffffff < -(iVar14 + (uint)(uVar11 < uVar8))) {
      uVar11 = 0;
      iVar14 = 0;
      do {
                    /* Unresolved local var: u64 carry2@[???]
                       Unresolved local var: u64 t2@[???] */
        uVar13 = *(uint *)(iVar7 + iVar14 * 4);
        uVar4 = auStack_4030[iVar14 + 1];
        uVar8 = uVar11 + uVar13;
        *(uint *)(iVar7 + iVar14 * 4) = uVar8 + uVar4;
        uVar11 = (uint)CARRY4(uVar11,uVar13) + (uint)CARRY4(uVar8,uVar4);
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
    iVar7 = iVar7 + 0xfffffffc;
    bVar22 = iVar16 == 0;
    iVar16 = iVar16 + -1;
    if (bVar22) {
      if ((int)uVar3 < 0) {
        puVar5 = (uint *)r_p;
        puVar10 = local_202c;
        do {
          iVar19 = iVar19 + -1;
                    /* Unresolved local var: bool is_shl@[???] */
          *puVar5 = *puVar10 >> iVar20;
          puVar5 = puVar5 + 1;
          puVar10 = puVar10 + 1;
        } while (iVar19 != 0);
      }
      else {
        iVar16 = uVar12 + 1;
        puVar5 = (uint *)((int)local_202c + 4);
        puVar10 = (uint *)r_p;
        do {
          uVar17 = *puVar5;
          iVar16 = iVar16 + -1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg5(r5)] */
          *puVar10 = uVar17 << (uVar3 & 0xff) | local_202c[0] >> iVar20;
          puVar5 = puVar5 + 1;
          puVar10 = puVar10 + 1;
          local_202c[0] = uVar17;
        } while (iVar16 != 0);
      }
                    /* Unresolved local var: bool is_shl@[???] */
      *(uint *)(r_p + uVar12 * 4) = *(uint *)((int)local_202c + uVar12 * 4) >> iVar20;
      return;
    }
  } while( true );
}

