
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __udivei4(u8 *q_p,u8 *u_p,u8 *v_p,usize bits)

{
  bool bVar1;
  longlong lVar2;
  u64 uVar3;
  uint *puVar4;
  uint uVar5;
  uint uVar6;
  u8 *puVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint *puVar11;
  int iVar12;
  uint *puVar13;
  uint uVar14;
  uint *puVar15;
  uint uVar16;
  int *piVar17;
  uint uVar18;
  u64 *puVar19;
  int iVar20;
  uint uVar21;
  ulonglong uVar22;
  uint local_4034;
  undefined8 local_4030;
  int local_202c;
  uint auStack_2028 [2048];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[DW_OP_breg7(a3): 0; DW_OP_constu:
                       18446744073709551608; DW_OP_and; DW_OP_stack_value] */
  if (bits == 0) {
    uVar6 = 1;
  }
  else {
    uVar9 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar6 = 8;
    if (uVar9 < 8) {
      uVar6 = uVar9;
    }
  }
  uVar6 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar6) - 1 & -uVar6 & 0xffff;
                    /* Unresolved local var: u32[2048] vn@[DW_OP_breg29(sp): +44]
                       Unresolved local var: u32[2049] un@[DW_OP_breg29(sp): +8236]
                       Unresolved local var: usize m@[???]
                       Unresolved local var: usize n@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u6 s@[???]
                       Unresolved local var: usize j@[???] */
  uVar9 = uVar6 >> 2;
  if (uVar6 != 0) {
    puVar7 = q_p;
    do {
      puVar7[0] = 0;
      puVar7[1] = 0;
      puVar7[2] = 0;
      puVar7[3] = 0;
      uVar6 = uVar6 - 4;
      puVar7 = puVar7 + 4;
    } while (uVar6 != 0);
  }
  uVar21 = uVar9 - 1;
  uVar8 = *(uint *)(u_p + uVar21 * 4);
  uVar6 = uVar21;
  if (uVar8 == 0) {
    puVar13 = (uint *)(u_p + uVar9 * 4 + -8);
    do {
      if (uVar6 == 0) {
        return;
      }
      uVar8 = *puVar13;
      uVar6 = uVar6 - 1;
      puVar13 = puVar13 + -1;
    } while (uVar8 == 0);
  }
  iVar12 = *(int *)(v_p + uVar21 * 4);
  if (iVar12 == 0) {
    puVar7 = v_p + uVar9 * 4 + -8;
    do {
      iVar12 = *(int *)puVar7;
      puVar7 = puVar7 + -4;
      uVar21 = uVar21 - 1;
    } while (iVar12 == 0);
  }
  if (uVar21 <= uVar6) {
    uVar9 = LZCOUNT(iVar12);
    uVar14 = (int)((0x20 - uVar9) * 0x4000000) >> 0x1a;
    puVar13 = (uint *)((int)&local_4030 + 4);
    if (uVar21 != 0) {
      if ((int)uVar14 < 0) {
        puVar7 = v_p + uVar21 * 4;
        puVar4 = puVar13 + uVar21;
        uVar18 = uVar21;
        do {
          iVar12 = *(int *)puVar7;
          puVar7 = puVar7 + -4;
          uVar18 = uVar18 - 1;
          *puVar4 = iVar12 << (uVar9 & 0x1f);
          puVar4 = puVar4 + -1;
        } while (uVar18 != 0);
      }
      else {
        puVar11 = puVar13 + uVar21;
        puVar4 = (uint *)(v_p + uVar21 * 4);
        uVar16 = *puVar4;
        uVar18 = uVar21;
        do {
          puVar4 = puVar4 + -1;
                    /* Unresolved local var: bool is_shl@[???] */
          uVar5 = uVar16 << (uVar9 & 0x1f);
          uVar16 = *puVar4;
          uVar18 = uVar18 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg8(t0)] */
          *puVar11 = uVar16 >> (uVar14 & 0x1f) | uVar5;
          puVar11 = puVar11 + -1;
        } while (uVar18 != 0);
      }
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg8(t0)] */
    uVar18 = uVar8 >> (uVar14 & 0x1f);
    local_4030._4_4_ = *(int *)v_p;
    if ((int)uVar14 < 0) {
      uVar18 = 0;
    }
    piVar17 = (int *)((int)&local_4030 + (uVar6 + 0x801) * 4);
    auStack_2028[uVar6] = uVar18;
                    /* Unresolved local var: bool is_shl@[???] */
    local_4030._4_4_ = local_4030._4_4_ << (uVar9 & 0x1f);
    if (uVar6 != 0) {
      if ((int)uVar14 < 0) {
        puVar7 = u_p + uVar6 * 4;
        uVar8 = uVar6;
        do {
          iVar12 = *(int *)puVar7;
          puVar7 = puVar7 + -4;
          uVar8 = uVar8 - 1;
          *piVar17 = iVar12 << (uVar9 & 0x1f);
          piVar17 = piVar17 + -1;
        } while (uVar8 != 0);
      }
      else {
        puVar4 = (uint *)(u_p + uVar6 * 4);
        puVar11 = (uint *)((int)&local_4030 + (uVar6 + 0x801) * 4);
        uVar18 = uVar6;
        do {
          puVar4 = puVar4 + -1;
                    /* Unresolved local var: bool is_shl@[???] */
          uVar16 = uVar8 << (uVar9 & 0x1f);
          uVar8 = *puVar4;
          uVar18 = uVar18 - 1;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[DW_OP_reg8(t0)] */
          *puVar11 = uVar8 >> (uVar14 & 0x1f) | uVar16;
          puVar11 = puVar11 + -1;
        } while (uVar18 != 0);
      }
    }
    iVar12 = uVar6 - uVar21;
    puVar4 = (uint *)((int)&local_4030 + ((uVar6 + 0x801) - uVar21) * 4);
                    /* Unresolved local var: bool is_shl@[???] */
    local_202c = *(int *)u_p << (uVar9 & 0x1f);
    uVar6 = puVar13[uVar21];
    do {
      puVar19 = (u64 *)((int)&local_4030 + (uVar21 + iVar12 + 0x801) * 4);
      uVar3 = *puVar19;
      iVar20 = *(int *)((int)puVar19 + 4);
      uVar22 = __udivdi3(*puVar19,(ulonglong)uVar6);
      lVar2 = (uVar22 & 0xffffffff) * (ulonglong)uVar6;
      uVar9 = (uint)lVar2;
      iVar20 = (iVar20 - ((int)((ulonglong)lVar2 >> 0x20) + (int)(uVar22 >> 0x20) * uVar6)) -
               (uint)((uint)uVar3 < uVar9);
      uVar9 = (uint)uVar3 - uVar9;
      if (uVar21 == 0) {
        do {
          iVar10 = (int)(uVar22 >> 0x20);
          if (iVar10 == 0) break;
          uVar22 = CONCAT44(iVar10 - (uint)((int)uVar22 == 0),(int)uVar22 + -1);
          iVar10 = iVar20 + (uint)(uVar9 + uVar6 < uVar9);
          iVar20 = 0;
          uVar9 = uVar9 + uVar6;
        } while (iVar10 == 0);
      }
      else {
        do {
          iVar10 = (int)(uVar22 >> 0x20);
          if (iVar10 == 0) {
            lVar2 = (uVar22 & 0xffffffff) * (ulonglong)*(uint *)((int)&local_4030 + uVar21 * 4);
            uVar8 = (uint)((ulonglong)lVar2 >> 0x20);
            bVar1 = uVar9 < uVar8;
            if (uVar8 == uVar9) {
              bVar1 = *(uint *)((int)puVar19 + -4) < (uint)lVar2;
            }
            if (!bVar1) break;
          }
          uVar22 = CONCAT44(iVar10 - (uint)((int)uVar22 == 0),(int)uVar22 + -1);
          iVar10 = iVar20 + (uint)(uVar9 + uVar6 < uVar9);
          iVar20 = 0;
          uVar9 = uVar9 + uVar6;
        } while (iVar10 == 0);
      }
      iVar20 = 0;
      uVar9 = 0;
      puVar11 = puVar13;
      iVar10 = uVar21 + 1;
      puVar15 = puVar4;
      do {
                    /* Unresolved local var: u64 p@[???]
                       Unresolved local var: i64 t@[???] */
        uVar8 = *puVar11;
        puVar11 = puVar11 + 1;
        iVar10 = iVar10 + -1;
        lVar2 = (uVar22 & 0xffffffff) * (ulonglong)uVar8;
        uVar18 = uVar9 + (int)lVar2;
        uVar14 = (int)((ulonglong)lVar2 >> 0x20) + (int)(uVar22 >> 0x20) * uVar8;
        iVar20 = iVar20 + (uint)(uVar18 < uVar9) + (uint)(*puVar15 < uVar18);
        *puVar15 = *puVar15 - uVar18;
        uVar9 = uVar14 + iVar20;
        uVar8 = -iVar20;
        iVar20 = -(((int)uVar8 >> 0x1f) + (uint)(uVar14 < uVar8));
        puVar15 = puVar15 + 1;
      } while (iVar10 != 0);
      uVar8 = *(uint *)((int)puVar19 + 4);
      *(uint *)((int)puVar19 + 4) = uVar8 - uVar9;
      *(int *)(q_p + iVar12 * 4) = (int)uVar22;
      if ((int)-(iVar20 + (uint)(uVar8 < uVar9)) < 0) {
                    /* Unresolved local var: u64 carry2@[???] */
        uVar9 = 0;
        *(int *)(q_p + iVar12 * 4) = (int)uVar22 + -1;
        piVar17 = (int *)&local_4030;
        puVar11 = puVar4;
        iVar20 = uVar21 + 1;
        do {
          piVar17 = piVar17 + 1;
                    /* Unresolved local var: u64 t2@[???] */
          iVar10 = *piVar17;
          iVar20 = iVar20 + -1;
          uVar8 = uVar9 + *puVar11;
          *puVar11 = uVar8 + iVar10;
          puVar11 = puVar11 + 1;
          uVar9 = (uint)(uVar8 < uVar9) + (uint)(uVar8 + iVar10 < uVar8);
        } while (iVar20 != 0);
        *(uint *)((int)puVar19 + 4) = *(int *)((int)puVar19 + 4) + uVar9;
      }
                    /* Unresolved local var: u64 uu@[???]
                       Unresolved local var: u64 qhat@[???]
                       Unresolved local var: u64 rhat@[???]
                       Unresolved local var: i64 carry@[???]
                       Unresolved local var: i64 t@[???] */
      puVar4 = puVar4 + -1;
      bVar1 = iVar12 != 0;
      iVar12 = iVar12 + -1;
    } while (bVar1);
  }
  return;
}

