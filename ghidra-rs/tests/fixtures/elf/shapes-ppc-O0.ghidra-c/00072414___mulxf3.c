
/* WARNING: Removing unreachable block (ram,0x000725d4) */
/* WARNING: Type propagation algorithm not settling */

compiler_rt_f80__struct_2_Abi *
__mulxf3(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a,
        compiler_rt_f80__struct_2_Abi *b)

{
  bool bVar1;
  undefined1 uVar2;
  u16 uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  bool bVar7;
  uint uVar8;
  undefined4 in_register_00000028;
  uint uVar9;
  ulonglong in_r6;
  ulonglong uVar10;
  ulonglong uVar11;
  uint *puVar12;
  uint uVar13;
  ulonglong in_r7;
  ulonglong uVar14;
  uint uVar16;
  longlong lVar15;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  int iVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  uint uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  uint uVar29;
  longlong lVar30;
  uint in_stack_00000018;
  uint in_stack_0000001c;
  ushort in_stack_00000022;
  uint local_c0;
  uint local_bc [35];
  uint local_30;
  uint local_2c;
  ushort local_28;
  
  uVar18 = CONCAT44(in_register_00000028,b);
                    /* Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u64 productHi@[???]
                       Unresolved local var: u64 productLo@[???]
                       Unresolved local var: u80 result@[???] */
  uVar10 = in_r7 & 0x7fff;
  uVar22 = (ulonglong)in_stack_0000001c;
  uVar25 = (ulonglong)in_stack_00000018;
  uVar17 = in_stack_00000022 ^ in_r7;
  uVar14 = (ulonglong)in_stack_00000022 & 0x7fff;
  local_bc[0] = (uint)uVar17 & 0x8000;
  lVar30 = 0;
  if (((uVar10 - 0x7fff & 0xffff) < 0x8002) || ((uVar14 - 0x7fff & 0xffff) < 0x8002)) {
                    /* Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???] */
    bVar1 = b < (compiler_rt_f80__struct_2_Abi *)0x80000001;
    local_2c = (uint)in_r6;
    if (((uVar18 ^ 0x80000000) & 0xffffffff) == 0) {
      bVar1 = local_2c == 0;
      if ((~in_r7 & 0x7fff) == 0) goto LAB_00072550;
LAB_0007257c:
      if (uVar10 < 0x8000) {
LAB_00072588:
        bVar1 = true;
        bVar7 = true;
        if (uVar25 < 0x80000001) {
          if (uVar25 == 0x80000000) goto LAB_00072644;
LAB_000725a4:
          if (0x7fff < uVar14) goto LAB_00072650;
LAB_000725ac:
          if (uVar14 != 0x7fff) goto LAB_0007265c;
LAB_000725b4:
          if (bVar7) goto LAB_00072668;
        }
        else {
          bVar7 = false;
          if (uVar25 != 0x80000000) goto LAB_000725a4;
LAB_00072644:
          bVar7 = in_stack_0000001c == 0;
          if (uVar14 < 0x8000) goto LAB_000725ac;
LAB_00072650:
          bVar1 = false;
          if (uVar14 == 0x7fff) goto LAB_000725b4;
LAB_0007265c:
          if (bVar1) {
LAB_00072668:
            if ((in_r6 == 0 && uVar10 == 0x7fff) && uVar18 == 0xffffffff80000000) {
              if ((uVar22 == 0 && (in_stack_00000022 & 0x7fff) == 0) && uVar25 == 0) {
LAB_0007270c:
                puVar12 = &__anon_939538066;
                goto LAB_00072898;
              }
            }
            else {
              if ((uVar22 != 0 || uVar14 != 0x7fff) || uVar25 != 0xffffffff80000000) {
                if ((in_r6 == 0 && uVar10 == 0) && uVar18 == 0) {
                  puVar12 = &local_c0;
                  local_bc[2] = 0;
                  local_bc[1] = 0;
                }
                else {
                  if ((uVar22 != 0 || (in_stack_00000022 & 0x7fff) != 0) || uVar25 != 0) {
                    if (uVar10 == 1) {
                      uVar21 = (~uVar18 & 0xffffffff) >> 0x1f;
                    }
                    else {
                      uVar21 = (ulonglong)((int)uVar10 == 0);
                    }
                    lVar30 = 0;
                    if (uVar21 != 0) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
                      if (b == (compiler_rt_f80__struct_2_Abi *)0x0) {
                        lVar30 = LZCOUNT(local_2c) + 0x20;
                      }
                      else {
                        lVar30 = LZCOUNT(b);
                      }
                      uVar9 = (uint)lVar30;
                      in_r6 = (ulonglong)(local_2c << (uVar9 & 0x3f));
                      uVar18 = (ulonglong)
                               ((int)b << (uVar9 & 0x3f) | local_2c >> (0x20 - uVar9 & 0x3f) |
                               local_2c << (uVar9 - 0x20 & 0x3f));
                      lVar30 = 1 - lVar30;
                    }
                    uVar2 = (in_stack_00000022 & 0x7fff) != 0;
                    if (uVar14 == 1) {
                      uVar2 = 0x7fffffff < in_stack_00000018;
                    }
                    if (!(bool)uVar2) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
                      if (uVar25 == 0) {
                        lVar15 = LZCOUNT(in_stack_0000001c) + 0x20;
                      }
                      else {
                        lVar15 = LZCOUNT(in_stack_00000018);
                      }
                      uVar9 = (uint)lVar15;
                      uVar22 = (ulonglong)(in_stack_0000001c << (uVar9 & 0x3f));
                      uVar25 = (ulonglong)
                               (in_stack_00000018 << (uVar9 & 0x3f) |
                                in_stack_0000001c >> (0x20 - uVar9 & 0x3f) |
                               in_stack_0000001c << (uVar9 - 0x20 & 0x3f));
                      lVar30 = (lVar30 - lVar15) + 1;
                    }
                    goto LAB_00072478;
                  }
                  local_bc[8] = local_bc[0];
                  local_bc[10] = 0;
                  local_bc[9] = 0;
                  puVar12 = local_bc + 7;
                  local_bc[7] = 0;
                  local_bc[6] = 0;
                  local_bc[5] = 0;
                  local_bc[4] = 0;
                  local_bc[3] = 0;
                }
                goto LAB_000726d8;
              }
              if ((in_r6 == 0 && uVar10 == 0) && uVar18 == 0) goto LAB_0007270c;
            }
LAB_00072688:
            local_28 = (ushort)uVar17 | 0x7fff;
            local_2c = 0;
            local_30 = 0x80000000;
            goto LAB_00072890;
          }
        }
        local_30 = in_stack_00000018 | 0x40000000;
        puVar12 = &local_30;
        goto LAB_00072898;
      }
    }
    else {
      if ((~in_r7 & 0x7fff) != 0) goto LAB_0007257c;
LAB_00072550:
      if (bVar1) goto LAB_00072588;
    }
    local_30 = (uint)b | 0x40000000;
    puVar12 = &local_30;
    local_28 = (short)in_r7;
    goto LAB_00072898;
  }
LAB_00072478:
                    /* Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 r0@[???]
                       Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 phihi@[???]
                       Unresolved local var: u64 r1@[???] */
  uVar25 = uVar25 | 0x80000000;
  uVar21 = (in_r6 & 0xffffffff) * uVar22 >> 0x20;
  uVar29 = (uint)uVar18 | 0x80000000;
  uVar19 = (uVar14 + uVar10 + lVar30) - 0x3fff;
  uVar4 = uVar25 * (in_r6 & 0xffffffff) >> 0x20;
  uVar9 = (int)in_r6 * (int)uVar22;
  uVar10 = (longlong)(int)uVar25 * (longlong)(int)in_r6;
  uVar11 = uVar21 + uVar10;
  uVar5 = (uVar18 & 0xffffffff | 0x80000000) * uVar22 >> 0x20;
  uVar23 = (longlong)(int)uVar29 * (longlong)(int)uVar22;
  uVar26 = (longlong)(int)uVar29 * (longlong)(int)uVar25;
  uVar14 = (ulonglong)CARRY8(uVar21,uVar10);
  uVar27 = uVar4 + uVar26;
  uVar28 = uVar27 + uVar5;
  uVar10 = (ulonglong)CARRY8(uVar11,uVar23);
  uVar22 = uVar28 + uVar14 + (ulonglong)CARRY8(uVar11,uVar23);
  uVar21 = (uVar22 & 0x7fffffff) << 1 | (uVar11 + uVar23 & 0xffffffff) >> 0x1f;
  uVar14 = (((uVar18 & 0xffffffff | 0x80000000) * uVar25 >> 0x20) + (ulonglong)CARRY8(uVar4,uVar26)
            + (ulonglong)CARRY8(uVar27,uVar5) +
            (ulonglong)(CARRY8(uVar14,uVar10) || CARRY8(uVar28,uVar14 + uVar10)) & 0x7fffffff) << 1
           | (uVar22 & 0xffffffff) >> 0x1f;
  uVar10 = (uVar11 + uVar23 & 0x7fffffff) << 1 | (ulonglong)(uVar9 >> 0x1f);
  uVar9 = uVar9 * 2;
  iVar20 = (int)uVar19;
  if (0x7ffe < iVar20) goto LAB_00072688;
  if (iVar20 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
    uVar18 = -uVar19 + 1;
    if ((uVar18 & 0xffffffff) < 0x40) {
      uVar29 = (uint)uVar18;
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
      uVar8 = (int)-uVar19 - 0x1f;
      uVar16 = (uint)uVar21;
      uVar6 = iVar20 - 1U & 0x3f;
      uVar13 = (uint)uVar10;
      uVar24 = (uint)uVar14;
      uVar21 = (ulonglong)
               (uVar16 >> (uVar29 & 0x3f) | uVar24 << (0x20 - uVar29 & 0x3f) |
               uVar24 >> (uVar8 & 0x3f));
      uVar10 = (ulonglong)
               (uVar24 << uVar6 | uVar16 >> (0x20 - uVar6 & 0x3f) | uVar16 << (uVar6 - 0x20 & 0x3f)
               | uVar13 >> (uVar29 & 0x3f));
      uVar14 = (ulonglong)(uVar24 >> (uVar29 & 0x3f)) | 0x80000000;
      uVar9 = uVar16 << uVar6 |
              uVar9 >> (uVar29 & 0x3f) | uVar13 << (0x20 - uVar29 & 0x3f) | uVar13 >> (uVar8 & 0x3f)
              | (uint)(uVar9 << uVar6 != 0 ||
                      ((uVar13 << uVar6 != 0 || uVar9 >> (0x20 - uVar6 & 0x3f) != 0) ||
                      uVar9 << (uVar6 - 0x20 & 0x3f) != 0));
      uVar19 = 0;
      goto LAB_000727b4;
    }
    local_bc[0x10] = local_bc[0];
    local_bc[0x12] = 0;
    local_bc[0x11] = 0;
    puVar12 = local_bc + 0xf;
    local_bc[0xf] = 0;
    local_bc[0xe] = 0;
    local_bc[0xd] = 0;
    local_bc[0xc] = 0;
    local_bc[0xb] = 0;
LAB_000726d8:
    local_28 = (ushort)puVar12[1];
    local_2c = 0;
    local_30 = 0;
  }
  else {
    uVar19 = uVar19 & 0xffff;
LAB_000727b4:
    bVar1 = uVar9 != 0;
    if ((uVar10 ^ 0x80000000) != 0) {
      bVar1 = 0x80000000 < uVar10;
    }
    uVar25 = uVar21 + bVar1;
    uVar18 = (ulonglong)CARRY8(uVar21,(ulonglong)bVar1);
    uVar22 = uVar14 + uVar18;
    uVar17 = (uVar9 == 0 && (int)(uVar10 ^ 0x80000000) == 0) & uVar25;
    local_30 = (int)uVar22 + (uint)CARRY8(uVar17,uVar25);
    uVar10 = uVar19 + CARRY8(uVar14,uVar18) +
             (ulonglong)CARRY8(uVar22,(ulonglong)CARRY8(uVar17,uVar25));
    local_28 = (ushort)uVar10;
    uVar10 = uVar10 & 0xffff;
    if (uVar10 == 1 || (int)uVar10 != 0) {
      local_30 = local_30 | 0x80000000;
    }
    else {
      local_30 = local_30 & 0x7fffffff;
      local_28 = 0;
    }
    local_bc[0x17] = 0;
    local_bc[0x16] = 0;
    local_28 = local_28 | (ushort)local_bc[0];
    local_bc[0x15] = 0;
    local_bc[0x14] = 0;
    local_bc[0x13] = 0;
    local_2c = (int)uVar17 + (int)uVar25;
  }
LAB_00072890:
  puVar12 = &local_30;
LAB_00072898:
  uVar9 = *puVar12;
  uVar3 = *(u16 *)(puVar12 + 2);
  *(uint *)((int)&__return_storage_ptr__->mantissa + 4) = puVar12[1];
  *(uint *)&__return_storage_ptr__->mantissa = uVar9;
  __return_storage_ptr__->exponent = uVar3;
  return __return_storage_ptr__;
}

