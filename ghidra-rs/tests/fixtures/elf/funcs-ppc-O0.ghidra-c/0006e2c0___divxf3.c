
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

compiler_rt_f80__struct_2_Abi *
__divxf3(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a,
        compiler_rt_f80__struct_2_Abi *b)

{
  undefined1 uVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined1 *puVar7;
  uint uVar8;
  int iVar9;
  undefined4 in_register_00000028;
  ulonglong in_r6;
  int iVar10;
  ulonglong in_r7;
  ulonglong uVar11;
  ulonglong uVar12;
  int iVar13;
  ulonglong uVar14;
  int iVar15;
  ulonglong uVar16;
  uint uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  longlong lVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  longlong lVar31;
  ulonglong uVar32;
  ulonglong uVar33;
  ulonglong uVar34;
  ulonglong uVar35;
  ulonglong uVar36;
  longlong lVar37;
  ulonglong uVar38;
  int iVar39;
  uint uVar42;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar43;
  ulonglong uVar44;
  ulonglong uVar45;
  int iVar46;
  bool bVar47;
  uint in_stack_00000018;
  uint in_stack_0000001c;
  ushort in_stack_00000022;
  int local_1bc;
  undefined1 local_198 [32];
  undefined1 local_178 [64];
  undefined1 local_138 [116];
  int local_c4 [8];
  int local_a4 [41];
  
  uVar6 = CONCAT44(in_register_00000028,b);
  uVar43 = (ulonglong)in_stack_00000022;
  uVar42 = 0;
                    /* Unresolved local var: u80 aSignificand@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u80 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u64 q63b@[???]
                       Unresolved local var: u64 recip64@[???]
                       Unresolved local var: u64 correction64@[???]
                       Unresolved local var: u128 reciprocal@[???]
                       Unresolved local var: u128 correction@[???]
                       Unresolved local var: u64 cLo@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u128 quotient128@[???]
                       Unresolved local var: u64 quotient@[???]
                       Unresolved local var: u64 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar16 = (ulonglong)in_stack_0000001c;
  uVar14 = (ulonglong)in_stack_00000018;
  uVar11 = uVar43 ^ in_r7;
  uVar5 = (uint)uVar11 & 0x8000;
  if ((((in_r7 & 0x7fff) - 0x7fff & 0xffff) < 0x8002) ||
     (((uVar43 & 0x7fff) - 0x7fff & 0xffff) < 0x8002)) {
                    /* Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???] */
    uVar8 = (uint)in_r7 & 0x7fff;
    uVar17 = (uint)in_stack_00000022;
    bVar47 = b < (compiler_rt_f80__struct_2_Abi *)0x80000001;
    uVar24 = uVar6 ^ 0x80000000;
    if ((uVar24 & 0xffffffff) == 0) {
      bVar47 = (int)in_r6 == 0;
      if (uVar8 != 0x7fff) goto LAB_0006eb38;
LAB_0006ea34:
      if (bVar47) {
LAB_0006eb44:
        uVar24 = (ulonglong)uVar17;
        bVar47 = true;
        bVar2 = true;
        if (uVar14 < 0x80000001) {
          uVar23 = (ulonglong)uVar17 & 0x7fff;
          if (uVar14 != 0x80000000) goto LAB_0006eb70;
LAB_0006ec84:
          bVar2 = in_stack_0000001c == 0;
          if (0x7fff < uVar23) goto LAB_0006ec90;
LAB_0006eb78:
          uVar20 = uVar23 ^ 0x7fff;
          if (uVar20 == 0) goto LAB_0006eb80;
LAB_0006ec9c:
          if (bVar47) {
LAB_0006eca8:
            if ((in_r6 == 0 && uVar8 == 0x7fff) && uVar6 == 0xffffffff80000000) {
              uVar24 = uVar16 | uVar20 | uVar14 ^ 0xffffffff80000000;
              uVar42 = 0xc0000000;
              if (uVar24 != 0) {
                uVar42 = 0x80000000;
              }
              uVar43 = 0x7fff;
              if (uVar24 != 0) {
                uVar43 = uVar11 | 0x7fff;
              }
              uVar16 = 0;
              goto LAB_0006ed58;
            }
            if ((uVar16 == 0 && uVar20 == 0) && uVar14 == 0xffffffff80000000) {
              puVar7 = local_198;
            }
            else {
              if ((in_r6 != 0 || (in_r7 & 0x7fff) != 0) || uVar6 != 0) {
                if ((uVar16 == 0 && uVar23 == 0) && uVar14 == 0) {
                  uVar16 = 0;
                  uVar42 = 0x80000000;
                  uVar43 = uVar11 | 0x7fff;
                  uVar24 = 0;
                  goto LAB_0006ed58;
                }
                local_1bc = 0;
                if ((in_r7 & 0x7fff) == 0) {
                  uVar24 = (~uVar6 & 0xffffffff) >> 0x1f;
                }
                else {
                  uVar24 = 0;
                }
                if (uVar24 == 0) {
                  iVar9 = 0;
                  if (uVar14 < 0x80000000) goto LAB_0006ef28;
LAB_0006f090:
                  bVar47 = false;
                }
                else {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
                  if (b == (compiler_rt_f80__struct_2_Abi *)0x0) {
                    uVar24 = LZCOUNT((int)in_r6) + 0x20;
                  }
                  else {
                    uVar24 = LZCOUNT(b);
                  }
                  uVar4 = (uint)(uVar24 >> 3) & 0xc;
                  uVar42 = *(uint *)((int)local_a4 + uVar4 + 8);
                  uVar17 = (uint)uVar24 & 0x1f;
                  uVar8 = *(uint *)((int)local_a4 + uVar4 + 4);
                  in_r6 = (ulonglong)(uVar42 << uVar17);
                  uVar6 = (ulonglong)(uVar8 << uVar17 | uVar42 >> (0x20 - uVar17 & 0x3f));
                  uVar42 = (*(int *)((int)local_a4 + uVar4) << uVar17 |
                           uVar8 >> (0x20 - uVar17 & 0x3f)) & 0xffff;
                  local_1bc = 1 - (uint)uVar24;
                  iVar9 = local_1bc;
                  if (0x7fffffff < uVar14) goto LAB_0006f090;
LAB_0006ef28:
                  bVar47 = true;
                  local_1bc = iVar9;
                }
                if (uVar23 != 0) {
                  bVar47 = false;
                }
                uVar8 = 0;
                if (bVar47) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
                  if (uVar14 == 0) {
                    uVar14 = LZCOUNT(in_stack_0000001c) + 0x20;
                  }
                  else {
                    uVar14 = LZCOUNT(in_stack_00000018);
                  }
                  uVar3 = (uint)(uVar14 >> 3) & 0xc;
                  uVar4 = (uint)uVar14 & 0x1f;
                  uVar8 = *(uint *)((int)local_c4 + uVar3 + 8);
                  uVar17 = *(uint *)((int)local_c4 + uVar3 + 4);
                  uVar16 = (ulonglong)(uVar8 << uVar4);
                  local_1bc = (uint)uVar14 + local_1bc + -1;
                  uVar14 = (ulonglong)(uVar17 << uVar4 | uVar8 >> (0x20 - uVar4 & 0x3f));
                  uVar8 = (*(int *)((int)local_c4 + uVar3) << uVar4 |
                          uVar17 >> (0x20 - uVar4 & 0x3f)) & 0xffff;
                }
                goto LAB_0006e378;
              }
              if ((uVar16 == 0 && uVar23 == 0) && uVar14 == 0) {
                uVar16 = 0;
                uVar42 = 0xc0000000;
                uVar43 = 0x7fff;
                uVar24 = 0;
                goto LAB_0006ed58;
              }
              puVar7 = local_178;
            }
            goto LAB_0006ed4c;
          }
        }
        else {
          bVar2 = false;
          uVar23 = (ulonglong)uVar17 & 0x7fff;
          if (uVar14 == 0x80000000) goto LAB_0006ec84;
LAB_0006eb70:
          if (uVar23 < 0x8000) goto LAB_0006eb78;
LAB_0006ec90:
          bVar47 = false;
          uVar20 = uVar23 ^ 0x7fff;
          if (uVar20 != 0) goto LAB_0006ec9c;
LAB_0006eb80:
          if (bVar2) goto LAB_0006eca8;
        }
        uVar42 = in_stack_00000018 | 0x40000000;
        goto LAB_0006ed58;
      }
    }
    else {
      if (uVar8 == 0x7fff) goto LAB_0006ea34;
LAB_0006eb38:
      if (uVar8 < 0x8000) goto LAB_0006eb44;
    }
    uVar42 = (uint)b | 0x40000000;
    uVar16 = in_r6;
    uVar43 = in_r7;
  }
  else {
    uVar8 = 0;
    local_1bc = 0;
LAB_0006e378:
    uVar34 = -uVar16 - 0x6219b7c;
    uVar24 = uVar16 * (uVar34 & 0xffffffff) >> 0x20;
    uVar20 = 0x7504f333 - (uVar14 + (0xfffffffff9de6484 < uVar16));
    uVar17 = (uint)uVar16;
    iVar15 = (int)uVar14;
    iVar10 = (int)uVar34;
                    /* Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum6@[???] */
    uVar28 = (uVar14 * (uVar34 & 0xffffffff) >> 0x20) +
             (ulonglong)CARRY8((longlong)iVar15 * (longlong)iVar10,uVar24);
    iVar9 = (int)uVar20;
    uVar23 = (uVar16 * (uVar20 & 0xffffffff) >> 0x20) +
             (ulonglong)
             CARRY8((longlong)(int)uVar17 * (longlong)iVar9,
                    (longlong)iVar15 * (longlong)iVar10 + uVar24);
    uVar29 = uVar28 + uVar23;
    uVar30 = (longlong)iVar15 * (longlong)iVar9 + uVar29;
    lVar31 = uVar30 + (longlong)iVar10 * (longlong)(int)uVar8;
    uVar24 = -lVar31;
    uVar28 = -((ulonglong)(lVar31 != 0) +
              (uVar14 * (uVar20 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar28,uVar23) +
              (ulonglong)CARRY8((longlong)iVar15 * (longlong)iVar9,uVar29) +
              ((uVar34 & 0xffffffff) * (ulonglong)uVar8 >> 0x20) +
              (longlong)iVar9 * (longlong)(int)uVar8 +
              (ulonglong)CARRY8(uVar30,(longlong)iVar10 * (longlong)(int)uVar8));
    uVar23 = (uVar24 & 0xffffffff) * (uVar34 & 0xffffffff) >> 0x20;
    uVar29 = (longlong)(int)uVar28 * (longlong)iVar10;
    uVar35 = uVar29 + uVar23;
    uVar23 = ((uVar28 & 0xffffffff) * (uVar34 & 0xffffffff) >> 0x20) +
             (ulonglong)CARRY8(uVar29,uVar23);
    uVar29 = (longlong)(int)uVar24 * (longlong)iVar9;
    uVar30 = ((uVar24 & 0xffffffff) * (uVar20 & 0xffffffff) >> 0x20) +
             (ulonglong)CARRY8(uVar29,uVar35);
    uVar34 = uVar23 + uVar30;
    uVar24 = (longlong)(int)uVar28 * (longlong)iVar9;
    uVar32 = uVar24 + uVar34;
    uVar35 = (uVar32 & 0x7fffffff) << 1 | (uVar29 + uVar35 & 0xffffffff) >> 0x1f;
    uVar30 = (((uVar28 & 0xffffffff) * (uVar20 & 0xffffffff) >> 0x20) +
              (ulonglong)CARRY8(uVar23,uVar30) + (ulonglong)CARRY8(uVar24,uVar34) & 0x7fffffff) << 1
             | (uVar32 & 0xffffffff) >> 0x1f;
    uVar24 = uVar35 * uVar16 >> 0x20;
    iVar9 = (int)uVar30;
    uVar23 = (uVar30 * uVar16 >> 0x20) +
             (ulonglong)CARRY8((longlong)iVar9 * (longlong)(int)uVar17,uVar24);
    iVar10 = (int)uVar35;
    uVar20 = (uVar35 * uVar14 >> 0x20) +
             (ulonglong)
             CARRY8((longlong)iVar10 * (longlong)iVar15,
                    (longlong)iVar9 * (longlong)(int)uVar17 + uVar24);
    uVar28 = uVar23 + uVar20;
    uVar29 = (longlong)iVar9 * (longlong)iVar15 + uVar28;
    lVar31 = uVar29 + (longlong)(int)uVar8 * (longlong)iVar10;
    uVar24 = -lVar31;
    uVar20 = -((ulonglong)(lVar31 != 0) +
              (uVar30 * uVar14 >> 0x20) + (ulonglong)CARRY8(uVar23,uVar20) +
              (ulonglong)CARRY8((longlong)iVar9 * (longlong)iVar15,uVar28) +
              (uVar8 * uVar35 >> 0x20) + (longlong)(int)uVar8 * (longlong)iVar9 +
              (ulonglong)CARRY8(uVar29,(longlong)(int)uVar8 * (longlong)iVar10));
    uVar23 = uVar35 * (uVar24 & 0xffffffff) >> 0x20;
    uVar28 = (longlong)iVar9 * (longlong)(int)uVar24;
    uVar29 = uVar28 + uVar23;
    uVar36 = (longlong)iVar10 * (longlong)(int)uVar20;
    uVar34 = (longlong)iVar9 * (longlong)(int)uVar20;
    uVar24 = (uVar30 * (uVar24 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar28,uVar23);
    uVar23 = (uVar35 * (uVar20 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar36,uVar29);
    uVar28 = uVar24 + uVar23;
    uVar32 = uVar34 + uVar28;
    uVar35 = (uVar32 & 0x7fffffff) << 1 | (uVar36 + uVar29 & 0xffffffff) >> 0x1f;
    uVar30 = ((uVar30 * (uVar20 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar24,uVar23) +
              (ulonglong)CARRY8(uVar34,uVar28) & 0x7fffffff) << 1 | (uVar32 & 0xffffffff) >> 0x1f;
    uVar24 = uVar35 * uVar16 >> 0x20;
    iVar9 = (int)uVar30;
    uVar23 = (uVar30 * uVar16 >> 0x20) +
             (ulonglong)CARRY8((longlong)iVar9 * (longlong)(int)uVar17,uVar24);
    iVar10 = (int)uVar35;
    uVar20 = (uVar35 * uVar14 >> 0x20) +
             (ulonglong)
             CARRY8((longlong)iVar10 * (longlong)iVar15,
                    (longlong)iVar9 * (longlong)(int)uVar17 + uVar24);
    uVar28 = uVar23 + uVar20;
    uVar29 = (longlong)iVar9 * (longlong)iVar15 + uVar28;
    lVar31 = uVar29 + (longlong)(int)uVar8 * (longlong)iVar10;
    uVar24 = -lVar31;
    uVar20 = -((ulonglong)(lVar31 != 0) +
              (uVar30 * uVar14 >> 0x20) + (ulonglong)CARRY8(uVar23,uVar20) +
              (ulonglong)CARRY8((longlong)iVar9 * (longlong)iVar15,uVar28) +
              (uVar8 * uVar35 >> 0x20) + (longlong)(int)uVar8 * (longlong)iVar9 +
              (ulonglong)CARRY8(uVar29,(longlong)(int)uVar8 * (longlong)iVar10));
    uVar23 = uVar35 * (uVar24 & 0xffffffff) >> 0x20;
    uVar28 = (longlong)iVar9 * (longlong)(int)uVar24;
    uVar29 = uVar28 + uVar23;
    uVar36 = (longlong)iVar10 * (longlong)(int)uVar20;
    uVar34 = (longlong)iVar9 * (longlong)(int)uVar20;
    uVar24 = (uVar30 * (uVar24 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar28,uVar23);
    uVar23 = (uVar35 * (uVar20 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar36,uVar29);
    uVar28 = uVar24 + uVar23;
    uVar32 = uVar34 + uVar28;
    uVar35 = (uVar32 & 0x7fffffff) << 1 | (uVar36 + uVar29 & 0xffffffff) >> 0x1f;
    uVar30 = ((uVar30 * (uVar20 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar24,uVar23) +
              (ulonglong)CARRY8(uVar34,uVar28) & 0x7fffffff) << 1 | (uVar32 & 0xffffffff) >> 0x1f;
    uVar24 = uVar35 * uVar16 >> 0x20;
    iVar9 = (int)uVar30;
    uVar23 = (uVar30 * uVar16 >> 0x20) +
             (ulonglong)CARRY8((longlong)iVar9 * (longlong)(int)uVar17,uVar24);
    iVar10 = (int)uVar35;
    uVar20 = (uVar35 * uVar14 >> 0x20) +
             (ulonglong)
             CARRY8((longlong)iVar10 * (longlong)iVar15,
                    (longlong)iVar9 * (longlong)(int)uVar17 + uVar24);
    uVar28 = uVar23 + uVar20;
    uVar29 = (longlong)iVar9 * (longlong)iVar15 + uVar28;
    lVar31 = uVar29 + (longlong)(int)uVar8 * (longlong)iVar10;
    uVar24 = -lVar31;
    uVar20 = -((ulonglong)(lVar31 != 0) +
              (uVar30 * uVar14 >> 0x20) + (ulonglong)CARRY8(uVar23,uVar20) +
              (ulonglong)CARRY8((longlong)iVar9 * (longlong)iVar15,uVar28) +
              (uVar8 * uVar35 >> 0x20) + (longlong)(int)uVar8 * (longlong)iVar9 +
              (ulonglong)CARRY8(uVar29,(longlong)(int)uVar8 * (longlong)iVar10));
    uVar23 = uVar35 * (uVar24 & 0xffffffff) >> 0x20;
    uVar28 = (longlong)iVar9 * (longlong)(int)uVar24;
    uVar29 = uVar28 + uVar23;
    uVar36 = (longlong)iVar10 * (longlong)(int)uVar20;
    uVar34 = (longlong)iVar9 * (longlong)(int)uVar20;
    uVar24 = (uVar30 * (uVar24 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar28,uVar23);
    uVar23 = (uVar35 * (uVar20 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar36,uVar29);
    uVar28 = uVar24 + uVar23;
    uVar32 = uVar34 + uVar28;
    uVar35 = (uVar32 & 0x7fffffff) << 1 | (uVar36 + uVar29 & 0xffffffff) >> 0x1f;
    uVar30 = ((uVar30 * (uVar20 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar24,uVar23) +
              (ulonglong)CARRY8(uVar34,uVar28) & 0x7fffffff) << 1 | (uVar32 & 0xffffffff) >> 0x1f;
    uVar24 = uVar35 * uVar16 >> 0x20;
    iVar9 = (int)uVar30;
    uVar23 = (uVar30 * uVar16 >> 0x20) +
             (ulonglong)CARRY8((longlong)iVar9 * (longlong)(int)uVar17,uVar24);
    iVar10 = (int)uVar35;
    uVar20 = (uVar35 * uVar14 >> 0x20) +
             (ulonglong)
             CARRY8((longlong)iVar10 * (longlong)iVar15,
                    (longlong)iVar9 * (longlong)(int)uVar17 + uVar24);
    uVar28 = uVar23 + uVar20;
    uVar29 = (longlong)iVar9 * (longlong)iVar15 + uVar28;
    lVar31 = uVar29 + (longlong)(int)uVar8 * (longlong)iVar10;
    uVar24 = -lVar31;
    uVar34 = -((ulonglong)(lVar31 != 0) +
              (uVar30 * uVar14 >> 0x20) + (ulonglong)CARRY8(uVar23,uVar20) +
              (ulonglong)CARRY8((longlong)iVar9 * (longlong)iVar15,uVar28) +
              (uVar8 * uVar35 >> 0x20) + (longlong)(int)uVar8 * (longlong)iVar9 +
              (ulonglong)CARRY8(uVar29,(longlong)(int)uVar8 * (longlong)iVar10));
    uVar23 = uVar35 * (uVar24 & 0xffffffff) >> 0x20;
    uVar20 = (longlong)iVar9 * (longlong)(int)uVar24;
    uVar28 = uVar20 + uVar23;
    uVar29 = (longlong)iVar10 * (longlong)(int)uVar34;
    uVar32 = (longlong)iVar9 * (longlong)(int)uVar34;
    uVar23 = (uVar30 * (uVar24 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar20,uVar23);
    uVar24 = (uVar35 * (uVar34 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar29,uVar28);
    uVar20 = uVar23 + uVar24;
    uVar35 = uVar32 + uVar20;
    uVar28 = (uVar35 & 0x7fffffff) << 1 | (uVar29 + uVar28 & 0xffffffff) >> 0x1f;
    uVar33 = uVar28 - 1;
    uVar25 = ((((uVar30 * (uVar34 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar23,uVar24) +
                (ulonglong)CARRY8(uVar32,uVar20) & 0x7fffffff) << 1 | (uVar35 & 0xffffffff) >> 0x1f)
             - 1) + (ulonglong)(uVar28 != 0);
    iVar13 = (int)uVar33;
                    /* Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product44@[???] */
    uVar30 = (longlong)iVar13 * (longlong)iVar15;
    iVar9 = (int)uVar25;
    uVar29 = (longlong)iVar9 * (longlong)(int)uVar17;
    uVar20 = (uVar33 & 0xffffffff) * uVar14 >> 0x20;
    uVar28 = (uVar25 & 0xffffffff) * uVar16 >> 0x20;
    uVar24 = (ulonglong)CARRY8(uVar29,uVar30);
    uVar32 = uVar28 + uVar20 + (ulonglong)CARRY8(uVar29,uVar30);
    uVar35 = uVar32 + (longlong)iVar9 * (longlong)iVar15;
    uVar23 = (uVar33 & 0xffffffff) * uVar16 >> 0x20;
    lVar21 = uVar29 + uVar30 + uVar23;
    uVar23 = (ulonglong)CARRY8(uVar29 + uVar30,uVar23);
    lVar37 = uVar35 + uVar23;
    lVar31 = (longlong)iVar13 * (longlong)(int)uVar17;
    uVar29 = -lVar31;
    bVar47 = (ulonglong)-lVar21 < (ulonglong)(lVar31 != 0);
    uVar22 = -((ulonglong)(lVar31 != 0) + lVar21);
    uVar34 = -((ulonglong)(lVar21 != 0 || bVar47) + lVar37);
    uVar18 = -((ulonglong)(lVar37 != 0 || (ulonglong)-lVar37 < (ulonglong)(lVar21 != 0 || bVar47)) +
              (ulonglong)(CARRY8(uVar20,uVar24) || CARRY8(uVar28,uVar20 + uVar24)) +
              ((uVar25 & 0xffffffff) * uVar14 >> 0x20) +
              (ulonglong)CARRY8(uVar32,(longlong)iVar9 * (longlong)iVar15) +
              (ulonglong)CARRY8(uVar35,uVar23));
    uVar42 = (uVar42 & 0x3fff) << 2 | (uint)((uVar6 & 0xffffffff) >> 0x1e);
                    /* Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product33@[???] */
    lVar31 = (in_r6 & 0x3fffffff) * 4;
    uVar38 = (uVar6 & 0x3fffffff) << 2 | (in_r6 & 0xffffffff) >> 0x1e;
    iVar10 = (int)lVar31;
    uVar23 = (uVar22 & 0xffffffff) * (uVar33 & 0xffffffff) >> 0x20;
    iVar39 = (int)uVar38;
                    /* Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
    uVar20 = (uVar34 & 0xffffffff) * (uVar33 & 0xffffffff) >> 0x20;
    uVar30 = (uVar18 & 0xffffffff) * (uVar33 & 0xffffffff) >> 0x20;
    uVar35 = (longlong)(int)uVar22 * (longlong)iVar13;
    uVar24 = (longlong)(int)uVar34 * (longlong)iVar9;
    uVar40 = (longlong)(int)uVar34 * (longlong)iVar13;
    uVar28 = (longlong)(int)uVar18 * (longlong)iVar13;
    uVar12 = uVar24 + uVar28;
    uVar34 = (uVar34 & 0xffffffff) * (uVar25 & 0xffffffff) >> 0x20;
    uVar6 = (ulonglong)CARRY8(uVar24,uVar28);
    uVar36 = uVar34 + uVar30 + (ulonglong)CARRY8(uVar24,uVar28);
    uVar28 = (uVar29 & 0xffffffff) * (uVar25 & 0xffffffff) >> 0x20;
    uVar32 = (uVar22 & 0xffffffff) * (uVar25 & 0xffffffff) >> 0x20;
    uVar19 = (longlong)(int)uVar29 * (longlong)iVar9;
    uVar44 = (longlong)(int)uVar22 * (longlong)iVar9;
    uVar26 = (longlong)(int)uVar18 * (longlong)iVar9;
    uVar22 = uVar36 + uVar26;
    uVar24 = (ulonglong)CARRY8(uVar19,uVar35);
    uVar27 = uVar28 + uVar23 + (ulonglong)CARRY8(uVar19,uVar35);
    uVar23 = (ulonglong)(CARRY8(uVar23,uVar24) || CARRY8(uVar28,uVar23 + uVar24));
    uVar45 = uVar44 + uVar40;
    uVar24 = (ulonglong)CARRY8(uVar44,uVar40);
    uVar28 = uVar32 + uVar20 + (ulonglong)CARRY8(uVar44,uVar40);
    uVar20 = (ulonglong)(CARRY8(uVar20,uVar24) || CARRY8(uVar32,uVar20 + uVar24));
    uVar24 = (ulonglong)CARRY8(uVar45,uVar27);
    uVar41 = uVar28 + uVar23 + (ulonglong)CARRY8(uVar45,uVar27);
    uVar28 = (ulonglong)(CARRY8(uVar23,uVar24) || CARRY8(uVar28,uVar23 + uVar24));
    uVar44 = uVar20 + uVar28;
    uVar24 = (ulonglong)CARRY8(uVar41,uVar12);
    uVar40 = uVar22 + uVar44 + (ulonglong)CARRY8(uVar41,uVar12);
    uVar23 = (ulonglong)
             CARRY8(uVar19 + uVar35,(uVar29 & 0xffffffff) * (uVar33 & 0xffffffff) >> 0x20);
    uVar32 = uVar45 + uVar27 + uVar23;
    uVar23 = (ulonglong)CARRY8(uVar45 + uVar27,uVar23);
    uVar27 = uVar41 + uVar12 + uVar23;
    uVar29 = (ulonglong)CARRY8(uVar41 + uVar12,uVar23);
    uVar35 = uVar40 + uVar29;
    uVar19 = uVar32 - 2;
    uVar23 = (ulonglong)(1 < uVar32);
    bVar47 = uVar23 != 0 || CARRY8(uVar27,uVar23 - 1);
    uVar33 = (uVar27 - 1) + (ulonglong)(1 < uVar32);
    uVar23 = (ulonglong)bVar47;
    uVar27 = (uVar35 - 1) + (ulonglong)bVar47;
    uVar32 = (uVar19 & 0xffffffff) * (ulonglong)uVar42 >> 0x20;
    uVar45 = (ulonglong)CARRY8(uVar20,uVar28) +
             (ulonglong)CARRY8(uVar44,(ulonglong)CARRY8(uVar41,uVar12)) +
             (ulonglong)(CARRY8(uVar30,uVar6) || CARRY8(uVar34,uVar30 + uVar6)) +
             ((uVar18 & 0xffffffff) * (uVar25 & 0xffffffff) >> 0x20) +
             (ulonglong)CARRY8(uVar36,uVar26) +
             (ulonglong)(CARRY8(uVar44,uVar24) || CARRY8(uVar22,uVar44 + uVar24)) +
             (ulonglong)CARRY8(uVar40,uVar29) + -1 +
             (ulonglong)(uVar23 != 0 || CARRY8(uVar35,uVar23 - 1));
    uVar24 = (uVar27 & 0xffffffff) * (ulonglong)uVar42 >> 0x20;
    uVar28 = (longlong)(int)uVar19 * (longlong)(int)uVar42;
    iVar13 = (int)uVar33;
    uVar20 = (longlong)iVar13 * (longlong)iVar39;
    iVar9 = (int)uVar27;
    uVar44 = uVar28 + uVar20;
    uVar23 = (uVar33 & 0xffffffff) * uVar38 >> 0x20;
    uVar6 = (ulonglong)CARRY8(uVar28,uVar20);
    uVar28 = uVar32 + uVar23 + (ulonglong)CARRY8(uVar28,uVar20);
    uVar23 = (ulonglong)(CARRY8(uVar23,uVar6) || CARRY8(uVar32,uVar23 + uVar6));
    uVar25 = (longlong)iVar9 * (longlong)iVar10;
    uVar20 = (uVar27 & 0xffffffff) * lVar31 >> 0x20;
    uVar6 = (ulonglong)CARRY8(uVar44,uVar25);
    uVar41 = uVar28 + uVar20 + (ulonglong)CARRY8(uVar44,uVar25);
    uVar35 = (uVar45 & 0xffffffff) * (ulonglong)uVar42 >> 0x20;
    iVar46 = (int)uVar45;
    uVar28 = (ulonglong)
             CARRY8(uVar23,(ulonglong)(CARRY8(uVar20,uVar6) || CARRY8(uVar28,uVar20 + uVar6)));
    uVar34 = (uVar19 & 0xffffffff) * uVar38 >> 0x20;
    uVar32 = (uVar27 & 0xffffffff) * uVar38 >> 0x20;
    uVar20 = uVar38 * (uVar45 & 0xffffffff) >> 0x20;
    uVar29 = (longlong)iVar9 * (longlong)(int)uVar42;
    uVar40 = (longlong)iVar9 * (longlong)iVar39;
    uVar30 = (longlong)iVar39 * (longlong)iVar46;
    uVar36 = uVar29 + uVar30;
    uVar6 = (ulonglong)CARRY8(uVar29,uVar30);
    uVar12 = uVar24 + uVar20 + (ulonglong)CARRY8(uVar29,uVar30);
    uVar29 = (ulonglong)(CARRY8(uVar20,uVar6) || CARRY8(uVar24,uVar20 + uVar6));
    uVar30 = (uVar33 & 0xffffffff) * (ulonglong)uVar42 >> 0x20;
    uVar26 = (longlong)iVar13 * (longlong)(int)uVar42;
    uVar22 = (longlong)iVar46 * (longlong)(int)uVar42;
    uVar6 = (ulonglong)CARRY8(uVar12,uVar22);
    uVar18 = uVar29 + uVar35 + (ulonglong)CARRY8(uVar12,uVar22);
    uVar20 = uVar36 + uVar23;
    uVar24 = (ulonglong)CARRY8(uVar36,uVar23);
    uVar27 = uVar12 + uVar22 + uVar28 + (ulonglong)CARRY8(uVar36,uVar23);
    uVar28 = (ulonglong)(CARRY8(uVar28,uVar24) || CARRY8(uVar12 + uVar22,uVar28 + uVar24));
    uVar12 = uVar18 + uVar28;
    uVar36 = (uVar33 & 0xffffffff) * lVar31 >> 0x20;
    uVar22 = lVar31 * (uVar45 & 0xffffffff) >> 0x20;
    uVar33 = (longlong)iVar10 * (longlong)iVar46;
    bVar47 = CARRY8((longlong)(int)uVar19 * (longlong)iVar39,(longlong)iVar13 * (longlong)iVar10);
    uVar24 = (ulonglong)bVar47;
    uVar23 = (ulonglong)(CARRY8(uVar36,uVar24) || CARRY8(uVar34,uVar36 + uVar24));
    uVar19 = uVar26 + uVar33;
    uVar24 = (ulonglong)CARRY8(uVar26,uVar33);
    uVar33 = uVar30 + uVar22 + (ulonglong)CARRY8(uVar26,uVar33);
    uVar30 = (ulonglong)(CARRY8(uVar22,uVar24) || CARRY8(uVar30,uVar22 + uVar24));
    uVar22 = uVar19 + uVar40;
    uVar24 = (ulonglong)CARRY8(uVar19,uVar40);
    uVar40 = uVar33 + uVar32 + (ulonglong)CARRY8(uVar19,uVar40);
    uVar24 = (ulonglong)(CARRY8(uVar32,uVar24) || CARRY8(uVar33,uVar32 + uVar24));
    uVar19 = uVar30 + uVar24;
    uVar30 = (ulonglong)CARRY8(uVar30,uVar24);
    bVar47 = CARRY8(uVar44 + uVar25,uVar34 + uVar36 + (ulonglong)bVar47);
    uVar24 = (ulonglong)bVar47;
    uVar36 = uVar41 + uVar23 + (ulonglong)bVar47;
    uVar34 = (ulonglong)(CARRY8(uVar23,uVar24) || CARRY8(uVar41,uVar23 + uVar24));
    uVar32 = (ulonglong)CARRY8(uVar34,(ulonglong)CARRY8(uVar36,uVar22));
    uVar24 = (ulonglong)CARRY8(uVar20,uVar40);
    bVar47 = CARRY8(uVar19,uVar24) || CARRY8(uVar27,uVar19 + uVar24);
    uVar27 = uVar27 + uVar19 + (ulonglong)CARRY8(uVar20,uVar40);
    uVar24 = (ulonglong)bVar47;
    uVar19 = uVar12 + uVar30 + (ulonglong)bVar47;
    uVar23 = (ulonglong)CARRY8(uVar36,uVar22);
    bVar47 = CARRY8(uVar34,uVar23) || CARRY8(uVar20 + uVar40,uVar34 + uVar23);
    uVar34 = uVar20 + uVar40 + uVar34 + (ulonglong)CARRY8(uVar36,uVar22);
    uVar23 = (ulonglong)bVar47;
    uVar20 = uVar27 + uVar32 + (ulonglong)bVar47;
    uVar23 = (ulonglong)(CARRY8(uVar32,uVar23) || CARRY8(uVar27,uVar32 + uVar23));
    uVar32 = uVar19 + uVar23;
    local_1bc = local_1bc + ((int)(in_r7 & 0x7fff) - (int)(uVar43 & 0x7fff));
    if ((char)((CARRY8(uVar35,uVar6) || CARRY8(uVar29,uVar35 + uVar6)) + CARRY8(uVar18,uVar28) +
               (CARRY8(uVar30,uVar24) || CARRY8(uVar12,uVar30 + uVar24)) + CARRY8(uVar19,uVar23)) ==
        '\0' && (uVar32 != 1 && (int)uVar32 == 0)) {
      local_1bc = local_1bc + -1;
      uVar6 = uVar20;
    }
    else {
      uVar6 = (uVar32 & 1) << 0x1f | (uVar20 & 0xffffffff) >> 1;
      uVar34 = (uVar20 & 1) << 0x1f | (uVar34 & 0xffffffff) >> 1;
    }
    lVar31 = (longlong)(int)uVar34 * (longlong)(int)uVar17;
    uVar43 = -lVar31;
    uVar16 = -((ulonglong)(lVar31 != 0) +
              ((uVar34 & 0xffffffff) * uVar16 >> 0x20) + (longlong)(int)uVar34 * (longlong)iVar15 +
              (longlong)(int)uVar6 * (longlong)(int)uVar17);
    if (0x3fff < local_1bc) {
      uVar24 = uVar11 & 0xffffffff;
      uVar42 = 0x80000000;
      uVar16 = 0;
      uVar43 = uVar24 | 0x7fff;
                    /* Unresolved local var: u1 round@[???]
                       Unresolved local var: u80 absResult@[???] */
      goto LAB_0006ed58;
    }
    if (-0x3fff < local_1bc) {
      uVar11 = ((ulonglong)uVar8 & 1) << 0x1f | uVar14 >> 1;
      uVar16 = uVar16 & 0xffffffff;
      uVar1 = uVar16 <= uVar11;
      if (uVar11 == uVar16) {
        uVar1 = (uVar43 & 0xffffffff) <= ((uVar14 & 1) << 0x1f | (ulonglong)(uVar17 >> 1));
      }
      uVar43 = (ulonglong)!(bool)uVar1;
      if (uVar8 >> 1 != 0) {
        uVar43 = 0;
      }
      uVar24 = uVar6 + CARRY8(uVar34,uVar43);
      uVar42 = (uint)uVar24 | 0x80000000;
      uVar16 = uVar34 + uVar43;
      uVar43 = (ulonglong)
               (local_1bc + 0x3fff + (uint)CARRY8(uVar6,(ulonglong)CARRY8(uVar34,uVar43)) & 0xffff |
               uVar5);
      goto LAB_0006ed58;
    }
    if (local_1bc + 0x3fff == 0) {
      uVar11 = ((ulonglong)uVar8 & 1) << 0x1f | uVar14 >> 1;
      uVar14 = (uVar14 & 1) << 0x1f | (ulonglong)(uVar17 >> 1);
      uVar16 = uVar16 & 0xffffffff;
      bVar47 = true;
      if (uVar11 < uVar16) {
        bVar47 = false;
        if (uVar14 < (uVar43 & 0xffffffff)) goto LAB_0006ee38;
LAB_0006ede0:
        bVar2 = true;
      }
      else {
        if ((uVar43 & 0xffffffff) <= uVar14) goto LAB_0006ede0;
LAB_0006ee38:
        bVar2 = false;
      }
      if (uVar11 == uVar16) {
        bVar47 = bVar2;
      }
      if (((uVar8 >> 1 == 0) && (!bVar47)) &&
         (uVar42 = 0x80000000, uVar34 == 0xffffffffffffffff && uVar6 == 0xffffffff7fffffff)) {
        uVar24 = (ulonglong)uVar5;
        uVar16 = 0;
        uVar43 = uVar24 | 1;
        goto LAB_0006ed58;
      }
    }
    puVar7 = local_138;
LAB_0006ed4c:
    uVar42 = 0;
    uVar24 = (ulonglong)*(uint *)(puVar7 + 4);
    uVar16 = 0;
    uVar43 = uVar24;
  }
LAB_0006ed58:
  *(uint *)&__return_storage_ptr__->mantissa = uVar42;
  __return_storage_ptr__->exponent = (u16)uVar43;
  *(int *)((int)&__return_storage_ptr__->mantissa + 4) = (int)uVar16;
  return (compiler_rt_f80__struct_2_Abi *)uVar24;
}

