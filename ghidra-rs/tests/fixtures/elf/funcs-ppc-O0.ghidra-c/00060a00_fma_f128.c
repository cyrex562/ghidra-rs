
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void fma_f128(f128 *z)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  uint uVar6;
  compiler_rt_comparef_Order cVar9;
  ulonglong uVar7;
  ulonglong uVar8;
  int iVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar15;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar16;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__;
  i32 iVar17;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar18;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  ulonglong in_r5;
  longlong lVar19;
  uint uVar20;
  int iVar21;
  ulonglong in_r6;
  undefined4 uVar22;
  undefined4 uVar23;
  ulonglong in_r7;
  uint uVar24;
  int iVar25;
  ulonglong in_r8;
  uint uVar26;
  ulonglong in_r9;
  uint uVar27;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r10;
  uint uVar28;
  undefined4 uVar29;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar30;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar31;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar32;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000008;
  uint in_stack_0000000c;
  undefined4 *in_stack_00000010;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_1e0;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_1dc;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_1cc;
  int local_1a8 [24];
  int local_148 [24];
  int local_e8 [8];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_c8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_c4;
  uint local_c0;
  uint local_bc;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_b8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_b4;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_b0;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a4;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a0;
  undefined4 local_9c;
  f128 local_98 [2];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_78;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_74;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  
  pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r5;
                    /* Unresolved local var: f128 adj@[???]
                       Unresolved local var: math.frexp.Frexp(f128) x1@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: f128 xs@[???]
                       Unresolved local var: math.frexp.Frexp(f128) x2@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: f128 ys@[???]
                       Unresolved local var: math.frexp.Frexp(f128) x3@[???]
                       Unresolved local var: i32 ez@[???]
                       Unresolved local var: f128 zs@[???]
                       Unresolved local var: i32 spread@[???]
                       Unresolved local var: compiler_rt.fma.dd128 xy@[???]
                       Unresolved local var: compiler_rt.fma.dd128 r@[???] */
  pcVar31 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r9;
                    /* Unresolved local var: u128 remove_sign@[???] */
  pcVar18 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
  pcVar32 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7;
  if (((~in_r5 & 0x7fff0000) == 0) || ((in_r9 & 0x7fff0000) == 0x7fff0000)) {
    pcVar18 = __multf3(pcVar15,pcVar18,pcVar32);
    pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7;
    uVar22 = (undefined4)in_r8;
    pcVar31 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
  }
  else {
    pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)*in_stack_00000010;
                    /* Unresolved local var: u128 remove_sign@[???] */
    if (((uint)pcVar11 & 0x7fff0000) == 0x7fff0000) {
      uVar22 = in_stack_00000010[2];
      *(undefined4 *)((int)z + 0xc) = in_stack_00000010[3];
      *(undefined4 *)((int)z + 8) = uVar22;
      local_64 = in_stack_00000010[1];
      local_68 = *in_stack_00000010;
LAB_00060ac0:
      *(undefined4 *)((int)z + 4) = local_64;
      *(undefined4 *)z = local_68;
      return;
    }
    pcVar30 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_stack_00000010[1];
    cVar9 = __cmptf2(pcVar15,pcVar18);
    if ((cVar9 == eq) || (cVar9 = __cmptf2(pcVar31,in__r10), cVar9 == eq)) {
      pcVar18 = __multf3(pcVar15,pcVar18,pcVar32);
      pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7;
      uVar22 = (undefined4)in_r8;
      pcVar31 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
    }
    else {
      uVar26 = in_stack_00000010[3];
      uVar28 = in_stack_00000010[2];
      cVar9 = __cmptf2(pcVar11,pcVar30);
      if (cVar9 == eq) {
        pcVar18 = __multf3(pcVar15,pcVar18,pcVar32);
        pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7;
        uVar22 = (undefined4)in_r8;
        pcVar31 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
        goto LAB_00060c1c;
      }
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u15 e@[???] */
      uVar7 = (in_r5 & 0xffffffff) >> 0x10 & 0x7fff;
      if (uVar7 == 0x7fff) {
        bVar5 = in_r8 != 0;
        bVar1 = (in_r5 & 0xffff) != 0;
        iVar10 = 0;
        uVar7 = 0;
        if ((bVar5 || in_r6 != 0) || (in_r7 != 0 || bVar1)) {
          uVar7 = in_r8;
        }
        in_r8 = uVar7;
        uVar7 = 0;
        if ((bVar5 || in_r6 != 0) || (in_r7 != 0 || bVar1)) {
          uVar7 = in_r7;
        }
      }
      else if (uVar7 == 0) {
        if ((in_r8 == 0 && in_r6 == 0) && (in_r7 == 0 && (in_r5 & 0xffff) == 0)) {
          in_r8 = 0;
          iVar10 = 0;
          uVar7 = 0;
        }
        else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
          uVar7 = (in_r5 & 0xffff) << 0x10 | (in_r6 & 0xffffffff) >> 0x10;
          if (uVar7 == 0) {
            uVar8 = LZCOUNT((uint)((in_r6 & 0xffffffff) << 0x10) | (uint)(in_r7 >> 0x10) & 0xffff) +
                    0x20;
          }
          else {
            uVar8 = LZCOUNT((int)uVar7);
          }
          uVar7 = (in_r7 & 0xffff) << 0x10 | (in_r8 & 0xffffffff) >> 0x10;
          if (uVar7 == 0) {
            lVar19 = LZCOUNT((int)((in_r8 & 0xffffffff) << 0x10)) + 0x20;
          }
          else {
            lVar19 = LZCOUNT((int)uVar7);
          }
          if (((in_r7 | in_r6) & 0xffffffff) >> 0x10 == 0 && ((in_r6 | in_r5) & 0xffff) == 0) {
            uVar8 = lVar19 + 0x40;
          }
                    /* Unresolved local var: bool is_shl@[???] */
          uVar6 = (uint)(uVar8 + 1 >> 3) & 0xc;
          bVar1 = (uVar8 & 0x7f) < 0x6f;
          uVar4 = (uint)(uVar8 + 1) & 0x1f;
          uVar27 = 0x20 - uVar4;
          uVar24 = *(uint *)((int)local_e8 + uVar6 + 4);
          uVar2 = *(uint *)((int)local_e8 + uVar6 + 8);
          if (bVar1) {
            uVar20 = uVar24 << uVar4 | uVar2 >> (uVar27 & 0x3f);
          }
          else {
            uVar20 = 0;
          }
          uVar3 = *(uint *)((int)local_e8 + uVar6 + 0xc);
          if (bVar1) {
            uVar7 = (ulonglong)(uVar2 << uVar4 | uVar3 >> (uVar27 & 0x3f));
            uVar24 = *(int *)((int)local_e8 + uVar6) << uVar4 | uVar24 >> (uVar27 & 0x3f);
            in_r8 = (ulonglong)(uVar3 << uVar4);
          }
          else {
            uVar7 = 0;
            uVar24 = 0;
            in_r8 = 0;
          }
          iVar10 = -0x3ffe - (int)uVar8;
          in_r6 = (ulonglong)uVar20;
          pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((uint)pcVar15 & 0x80000000 | uVar24 & 0xffff | 0x3ffe0000);
        }
      }
      else {
        iVar10 = ((uint)(in_r5 >> 0x10) & 0x7fff) - 0x3ffe;
        pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((uint)pcVar15 & 0x8000ffff | 0x3ffe0000);
        uVar7 = in_r7;
      }
      pcVar18 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
      uVar29 = (undefined4)in_r8;
      pcVar32 = (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar7;
      iVar21 = 0;
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u15 e@[???]
                       Unresolved local var: u112 m@[???] */
      uVar7 = (in_r9 & 0xffffffff) >> 0x10 & 0x7fff;
      if (uVar7 == 0x7fff) {
        pcVar14 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        if ((in_stack_0000000c != 0 || in__r10 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0)
            || (in_stack_00000008 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
               (in_r9 & 0xffff) != 0)) {
          pcVar14 = in_stack_00000008;
        }
        in_stack_00000008 = pcVar14;
      }
      else if (uVar7 == 0) {
        if ((in_stack_0000000c == 0 && in__r10 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0)
            && (in_stack_00000008 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
               (in_r9 & 0xffff) == 0)) {
          in_stack_00000008 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          iVar21 = 0;
        }
        else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
          uVar24 = (int)pcVar31 << 0x10 | (uint)in__r10 >> 0x10;
          if (uVar24 == 0) {
            uVar7 = LZCOUNT((int)in__r10 << 0x10 | (uint)in_stack_00000008 >> 0x10) + 0x20;
          }
          else {
            uVar7 = LZCOUNT(uVar24);
          }
          uVar24 = (int)in_stack_00000008 << 0x10 | in_stack_0000000c >> 0x10;
          if (uVar24 == 0) {
            lVar19 = LZCOUNT(in_stack_0000000c << 0x10) + 0x20;
          }
          else {
            lVar19 = LZCOUNT(uVar24);
          }
          if (((uint)in_stack_00000008 | (uint)in__r10) >> 0x10 == 0 &&
              (((uint)in__r10 | (uint)pcVar31) & 0xffff) == 0) {
            uVar7 = lVar19 + 0x40;
          }
                    /* Unresolved local var: bool is_shl@[???] */
          uVar6 = (uint)(uVar7 + 1 >> 3) & 0xc;
          bVar1 = (uVar7 & 0x7f) < 0x6f;
          uVar4 = (uint)(uVar7 + 1) & 0x1f;
          uVar27 = 0x20 - uVar4;
          uVar24 = *(uint *)((int)local_148 + uVar6 + 4);
          uVar2 = *(uint *)((int)local_148 + uVar6 + 8);
          if (bVar1) {
            in__r10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                      (uVar24 << uVar4 | uVar2 >> (uVar27 & 0x3f));
          }
          else {
            in__r10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          }
          if (bVar1) {
            in_stack_00000008 =
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)
                 (uVar2 << uVar4 | *(uint *)((int)local_148 + uVar6 + 0xc) >> (uVar27 & 0x3f));
            uVar24 = *(int *)((int)local_148 + uVar6) << uVar4 | uVar24 >> (uVar27 & 0x3f);
          }
          else {
            in_stack_00000008 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
            uVar24 = 0;
          }
          iVar21 = -0x3ffe - (int)uVar7;
          pcVar31 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((uint)pcVar31 & 0x80000000 | uVar24 & 0xffff | 0x3ffe0000);
        }
      }
      else {
        iVar21 = (int)uVar7 + -0x3ffe;
        pcVar31 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((uint)pcVar31 & 0x8000ffff | 0x3ffe0000);
      }
      iVar25 = 0;
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u15 e@[???]
                       Unresolved local var: u112 m@[???] */
      uVar24 = (uint)pcVar11 >> 0x10 & 0x7fff;
      if (uVar24 == 0x7fff) {
        bVar5 = uVar26 != 0;
        bVar1 = ((uint)pcVar11 & 0xffff) != 0;
        uVar24 = 0;
        if ((bVar5 || pcVar30 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
            (uVar28 != 0 || bVar1)) {
          uVar24 = uVar26;
        }
        uVar26 = uVar24;
        uVar24 = 0;
        if ((bVar5 || pcVar30 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
            (uVar28 != 0 || bVar1)) {
          uVar24 = uVar28;
        }
        uVar28 = uVar24;
      }
      else if (((uint)pcVar11 >> 0x10 & 0x7fff) == 0) {
        if ((uVar26 == 0 && pcVar30 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) &&
            (uVar28 == 0 && ((uint)pcVar11 & 0xffff) == 0)) {
          uVar28 = 0;
          uVar26 = 0;
          iVar25 = 0;
        }
        else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
          uVar24 = (int)pcVar11 << 0x10 | (uint)pcVar30 >> 0x10;
          if (uVar24 == 0) {
            uVar7 = LZCOUNT((int)pcVar30 << 0x10 | uVar28 >> 0x10) + 0x20;
          }
          else {
            uVar7 = LZCOUNT(uVar24);
          }
          uVar24 = uVar28 << 0x10 | uVar26 >> 0x10;
          if (uVar24 == 0) {
            lVar19 = LZCOUNT(uVar26 << 0x10) + 0x20;
          }
          else {
            lVar19 = LZCOUNT(uVar24);
          }
          if ((uVar28 | (uint)pcVar30) >> 0x10 == 0 &&
              (((uint)pcVar30 | (uint)pcVar11) & 0xffff) == 0) {
            uVar7 = lVar19 + 0x40;
          }
                    /* Unresolved local var: bool is_shl@[???] */
          uVar4 = (uint)(uVar7 + 1 >> 3) & 0xc;
          uVar2 = (uint)(uVar7 + 1) & 0x1f;
          uVar6 = 0x20 - uVar2;
          bVar1 = (uVar7 & 0x7f) < 0x6f;
          uVar24 = *(uint *)((int)local_1a8 + uVar4 + 4);
          uVar28 = *(uint *)((int)local_1a8 + uVar4 + 8);
          if (bVar1) {
            pcVar30 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                      (uVar24 << uVar2 | uVar28 >> (uVar6 & 0x3f));
          }
          else {
            pcVar30 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          }
          uVar26 = *(uint *)((int)local_1a8 + uVar4 + 0xc);
          if (bVar1) {
            uVar28 = uVar28 << uVar2 | uVar26 >> (uVar6 & 0x3f);
            uVar24 = *(int *)((int)local_1a8 + uVar4) << uVar2 | uVar24 >> (uVar6 & 0x3f);
            uVar26 = uVar26 << uVar2;
          }
          else {
            uVar28 = 0;
            uVar24 = 0;
            uVar26 = 0;
          }
          iVar25 = -0x3ffe - (int)uVar7;
          pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((uint)pcVar11 & 0x80000000 | uVar24 & 0xffff | 0x3ffe0000);
        }
      }
      else {
        iVar25 = uVar24 - 0x3ffe;
        pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((uint)pcVar11 & 0x8000ffff | 0x3ffe0000);
      }
      if ((iVar21 + iVar10) - iVar25 < 0xe3) {
        local_c8 = pcVar11;
        local_c4 = pcVar30;
        local_c0 = uVar28;
        local_bc = uVar26;
        ldexp__func_39((f128 *)&local_b8,(i32)&local_c8);
        local_1e0 = local_b0;
        local_1dc = local_b4;
        local_1cc = local_b8;
      }
      else {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
        local_1cc = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((uint)pcVar11 & 0x80000000 | 0x10000);
        local_1dc = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        local_1e0 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      }
                    /* Unresolved local var: compiler_rt.fma.dd128 ret@[???] */
      __multf3(pcVar15,pcVar18,pcVar32);
      pcVar30 = pcVar32;
      pcVar16 = pcVar18;
      pcVar11 = __subtf3(pcVar15,pcVar18,pcVar32);
      pcVar12 = __addtf3(pcVar11,pcVar16,pcVar30);
      pcVar13 = __subtf3(pcVar15,pcVar18,pcVar32);
      __multf3(pcVar31,in__r10,in_stack_00000008);
      pcVar15 = in__r10;
      pcVar11 = in_stack_00000008;
      pcVar14 = __subtf3(pcVar31,in__r10,in_stack_00000008);
      __addtf3(pcVar14,pcVar15,pcVar11);
      __subtf3(pcVar31,in__r10,in_stack_00000008);
      pcVar14 = pcVar30;
      a = pcVar16;
      pcVar11 = __multf3(pcVar12,pcVar16,pcVar30);
      pcVar15 = __multf3(pcVar12,pcVar16,pcVar30);
      __multf3(pcVar13,pcVar18,pcVar32);
      __addtf3(pcVar15,pcVar16,pcVar30);
      uVar22 = uVar29;
      pcVar15 = pcVar14;
      pcVar31 = a;
      pcVar16 = __addtf3(pcVar11,a,pcVar14);
      pcVar11 = __subtf3(pcVar11,a,pcVar14);
      pcVar11 = __addtf3(pcVar11,a,pcVar14);
      __multf3(pcVar13,pcVar18,pcVar32);
      pcVar12 = __addtf3(pcVar11,a,pcVar14);
      uVar23 = uVar22;
      pcVar11 = pcVar31;
      pcVar30 = pcVar15;
                    /* Unresolved local var: compiler_rt.fma.dd128 ret@[???] */
      pcVar13 = __addtf3(pcVar16,pcVar31,pcVar15);
      __subtf3(pcVar13,pcVar11,pcVar30);
      __subtf3(pcVar13,pcVar11,pcVar30);
      pcVar18 = pcVar31;
      pcVar32 = pcVar15;
      __return_storage_ptr__ = __subtf3(pcVar16,pcVar31,pcVar15);
      __subtf3(local_1cc,local_1dc,local_1e0);
      __addtf3(__return_storage_ptr__,pcVar18,pcVar32);
      cVar9 = __cmptf2(pcVar13,pcVar11);
      if (cVar9 != eq) {
        add_adjusted128();
        iVar17 = ilogb__func_38();
        if (iVar17 + iVar21 + iVar10 < -0x3ffe) {
          add_and_denorm128((i32)&local_58);
          *(undefined4 *)((int)z + 0xc) = local_4c;
          *(undefined4 *)((int)z + 8) = local_50;
          local_64 = local_54;
          local_68 = local_58;
        }
        else {
          local_78 = __addtf3(pcVar13,pcVar11,pcVar30);
          local_74 = pcVar11;
          local_70 = pcVar30;
          local_6c = uVar23;
          ldexp__func_39((f128 *)&local_68,(i32)&local_78);
          *(undefined4 *)((int)z + 0xc) = local_5c;
          *(undefined4 *)((int)z + 8) = local_60;
        }
        goto LAB_00060ac0;
      }
      pcVar18 = __addtf3(pcVar16,pcVar31,pcVar15);
      local_a8 = pcVar12;
      local_a4 = a;
      local_a0 = pcVar14;
      local_9c = uVar29;
      ldexp__func_39(local_98,(i32)&local_a8);
    }
  }
  pcVar18 = __addtf3(pcVar18,pcVar31,pcVar15);
LAB_00060c1c:
  *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)z + 4) = pcVar31;
  *(compiler_rt_f128__struct_0_Abi__struct_1 **)z = pcVar18;
  *(undefined4 *)((int)z + 0xc) = uVar22;
  *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)z + 8) = pcVar15;
  return;
}

