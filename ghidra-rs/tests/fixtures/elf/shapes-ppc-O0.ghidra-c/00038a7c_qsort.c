
/* WARNING: Type propagation algorithm not settling */

void qsort(anyopaque *base,usize n,usize size,_func_c_int_anyopaque_ptr_anyopaque_ptr *compare)

{
  undefined1 uVar1;
  uint uVar5;
  undefined1 *puVar6;
  longlong lVar2;
  ulonglong uVar3;
  bool bVar10;
  c_int cVar7;
  int iVar8;
  int iVar9;
  longlong lVar4;
  undefined4 in_register_00000020;
  byte bVar12;
  undefined1 *puVar11;
  ulonglong uVar13;
  byte bVar14;
  int iVar15;
  byte bVar16;
  byte bVar17;
  usize uVar20;
  ulonglong uVar18;
  ulonglong uVar19;
  int iVar21;
  byte bVar22;
  int iVar23;
  int iVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  uint uVar29;
  int iVar30;
  ulonglong uVar27;
  ulonglong uVar28;
  byte bVar33;
  uint uVar31;
  anyopaque *paVar32;
  anyopaque *paVar35;
  anyopaque *paVar36;
  ulonglong uVar34;
  anyopaque *paVar38;
  ulonglong uVar37;
  ulonglong uVar39;
  int iVar42;
  ulonglong uVar40;
  ulonglong uVar41;
  int iVar45;
  ulonglong uVar43;
  ulonglong uVar44;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar46;
  byte in_cr3;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  usize uVar47;
  usize uVar48;
  uint uStack_32c;
  c_stdlib_qsort_r_Context cStack_310;
  uint auStack_300 [3];
  byte abStack_2f4 [499];
  byte abStack_101 [64];
  byte abStack_c1 [117];
  uint uStack_4c;
  
  uVar19 = CONCAT44(in_register_00000020,n);
  uStack_4c = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
              (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
              (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
              | (uint)(in_cr7 & 0xf);
                    /* Unresolved local var: sort.pdq.Range[32] stack@[???]
                       Unresolved local var: u5 max_limit@[???]
                       Unresolved local var: sort.pdq.Range range@[???]
                       Unresolved local var: usize top@[???] */
  cStack_310.compare = wrap;
  uStack_32c = 0;
  if (n != 0) {
    uStack_32c = (uint)LZCOUNT(n) ^ 0x1f;
  }
  iVar23 = -size;
  bVar46 = (size == 0) << 1;
  iVar21 = 0;
  bVar33 = 1;
  uVar25 = 0;
  bVar22 = 1;
  bVar12 = 1;
  cStack_310.base = base;
  cStack_310.size = size;
  cStack_310.arg = compare;
  do {
                    /* Unresolved local var: usize smaller_end_exclusive_offset@[???]
                       Unresolved local var: usize larger_start_offset@[???]
                       Unresolved local var: usize smaller_start_offset@[???]
                       Unresolved local var: bool was_balanced@[???]
                       Unresolved local var: bool left_is_smaller@[???]
                       Unresolved local var: bool was_partitioned@[???]
                       Unresolved local var: usize larger_end_exclusive_offset@[???]
                       Unresolved local var: bool larger_is_leftmost@[???]
                       Unresolved local var: bool smaller_is_leftmost@[???]
                       Unresolved local var: usize len@[???]
                       Unresolved local var: usize pivot@[???]
                       Unresolved local var: sort.pdq.Hint hint@[???]
                       Unresolved local var: usize mid@[???]
                       Unresolved local var: usize left_len@[???]
                       Unresolved local var: usize right_len@[???]
                       Unresolved local var: usize balanced_threshold@[???]
                       Unresolved local var: usize smaller_len@[???] */
    uVar39 = uVar19 - uVar25;
    iVar8 = iVar21;
    while (uVar48 = (usize)uVar25, 0x18 < (uVar39 & 0xffffffff)) {
      uVar20 = (usize)uVar19;
      if (uStack_32c == 0) {
                    /* Unresolved local var: usize i@[???] */
        uVar39 = ((uVar39 & 0xffffffff) >> 1) + uVar25;
        do {
          uVar39 = uVar39 - 1;
                    /* Unresolved local var: usize cur@[???]
                       Unresolved local var: usize child@[???]
                       Unresolved local var: usize next_child@[???] */
          uVar28 = uVar39 - uVar25;
          if (-1 < (longlong)uVar28) {
            if ((bool)(bVar46 >> 1 & 1)) {
              while( true ) {
                lVar4 = (uVar28 & 0x7fffffff) * 2 + uVar25;
                uVar37 = lVar4 + 1;
                if ((uVar19 & 0xffffffff) <= (uVar37 & 0xffffffff)) break;
                uVar40 = lVar4 + 2;
                uVar28 = uVar37;
                if ((uVar40 & 0xffffffff) < (uVar19 & 0xffffffff)) {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
                  cVar7 = (*compare)(base,base);
                  uVar28 = uVar40;
                  if (-1 < cVar7) {
                    uVar28 = uVar37;
                  }
                }
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
                cVar7 = (*compare)(base,base);
                if ((cVar7 < 0) || (uVar28 = uVar28 - uVar25, (longlong)uVar28 < 0)) break;
              }
            }
            else {
              uVar37 = uVar39;
              do {
                lVar4 = (uVar28 & 0x7fffffff) * 2 + uVar25;
                uVar28 = lVar4 + 1;
                if ((uVar19 & 0xffffffff) <= (uVar28 & 0xffffffff)) break;
                uVar27 = lVar4 + 2;
                uVar40 = uVar28;
                if ((uVar27 & 0xffffffff) < (uVar19 & 0xffffffff)) {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
                  cVar7 = (*compare)(base + (int)uVar28 * size,base + (int)uVar27 * size);
                  uVar40 = uVar27;
                  if (-1 < cVar7) {
                    uVar40 = uVar28;
                  }
                }
                iVar21 = (int)uVar40 * size;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
                iVar24 = (int)uVar37 * size;
                cVar7 = (*compare)(base + iVar21,base + iVar24);
                paVar35 = base;
                uVar47 = size;
                if (cVar7 < 0) break;
                do {
                    /* Unresolved local var: u8 tmp@[???] */
                  uVar1 = paVar35[iVar21];
                  paVar35[iVar21] = paVar35[iVar24];
                  paVar35[iVar24] = uVar1;
                  uVar47 = uVar47 - 1;
                  paVar35 = paVar35 + 1;
                } while (uVar47 != 0);
                uVar28 = uVar40 - uVar25;
                uVar37 = uVar40;
              } while (-1 < (longlong)uVar28);
            }
          }
        } while ((uVar25 & 0xffffffff) < (uVar39 & 0xffffffff));
        if ((bool)(bVar46 >> 1 & 1)) {
          do {
            uVar19 = uVar19 - 1;
            uVar39 = 0;
            while( true ) {
                    /* Unresolved local var: usize cur@[???]
                       Unresolved local var: usize child@[???]
                       Unresolved local var: usize next_child@[???] */
              lVar4 = (uVar39 & 0x7fffffff) * 2 + uVar25;
              uVar28 = lVar4 + 1;
              if ((uVar19 & 0xffffffff) <= (uVar28 & 0xffffffff)) break;
              uVar37 = lVar4 + 2;
              uVar39 = uVar28;
              if ((uVar37 & 0xffffffff) < (uVar19 & 0xffffffff)) {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
                cVar7 = (*compare)(base,base);
                uVar39 = uVar37;
                if (-1 < cVar7) {
                  uVar39 = uVar28;
                }
              }
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
              cVar7 = (*compare)(base,base);
              if ((cVar7 < 0) || (uVar39 = uVar39 - uVar25, (longlong)uVar39 < 0)) break;
            }
          } while ((uVar25 & 0xffffffff) < (uVar19 & 0xffffffff));
        }
        else {
          iVar21 = size * (uVar20 - 1);
          do {
            uVar19 = uVar19 - 1;
            paVar35 = base;
            uVar20 = size;
            do {
                    /* Unresolved local var: u8 tmp@[???] */
              uVar1 = paVar35[uVar48 * size];
              paVar35[uVar48 * size] = paVar35[iVar21];
              paVar35[iVar21] = uVar1;
              paVar35 = paVar35 + 1;
              uVar20 = uVar20 - 1;
            } while (uVar20 != 0);
            uVar28 = 0;
            uVar39 = uVar25;
            do {
                    /* Unresolved local var: usize cur@[???]
                       Unresolved local var: usize child@[???]
                       Unresolved local var: usize next_child@[???] */
              lVar4 = (uVar28 & 0x7fffffff) * 2 + uVar25;
              uVar28 = lVar4 + 1;
              if ((uVar19 & 0xffffffff) <= (uVar28 & 0xffffffff)) break;
              uVar40 = lVar4 + 2;
              uVar37 = uVar28;
              if ((uVar40 & 0xffffffff) < (uVar19 & 0xffffffff)) {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
                cVar7 = (*compare)(base + (int)uVar28 * size,base + (int)uVar40 * size);
                uVar37 = uVar40;
                if (-1 < cVar7) {
                  uVar37 = uVar28;
                }
              }
              iVar24 = (int)uVar37 * size;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
              iVar15 = (int)uVar39 * size;
              cVar7 = (*compare)(base + iVar24,base + iVar15);
              paVar35 = base;
              uVar20 = size;
              if (cVar7 < 0) break;
              do {
                    /* Unresolved local var: u8 tmp@[???] */
                uVar1 = paVar35[iVar24];
                paVar35[iVar24] = paVar35[iVar15];
                paVar35[iVar15] = uVar1;
                uVar20 = uVar20 - 1;
                paVar35 = paVar35 + 1;
              } while (uVar20 != 0);
              uVar28 = uVar37 - uVar25;
              uVar39 = uVar37;
            } while (-1 < (longlong)uVar28);
            iVar21 = iVar21 - size;
          } while ((uVar25 & 0xffffffff) < (uVar19 & 0xffffffff));
        }
        goto LAB_00039b78;
      }
      if ((bVar33 & 1) == 0) {
        breakPatterns__func_70(uVar48,uVar20,&cStack_310);
        uStack_32c = uStack_32c - 1;
      }
                    /* Unresolved local var: usize len@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: usize swaps@[???]
                       Unresolved local var: usize k@[???]
                       Unresolved local var: usize j@[???] */
      iVar21 = (int)((uVar39 & 0xffffffff) >> 2);
      iVar45 = iVar21 + uVar48;
      uVar29 = (uint)((uVar39 & 0xffffffff) >> 1) & 0x7ffffffe;
      iVar24 = iVar21 * 3 + uVar48;
      iVar21 = uVar29 + uVar48;
      iVar15 = iVar24 * size;
      if ((uVar39 & 0xffffffff) < 0x32) {
        uVar31 = 0;
LAB_00038f54:
        paVar36 = base + iVar21 * size;
        paVar38 = base + iVar45 * size;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
        cVar7 = (*compare)(paVar36,paVar38);
        uVar5 = uVar31;
        if (cVar7 < 0) {
          uVar5 = uVar31 + 1;
          if (!(bool)(bVar46 >> 1 & 1)) goto LAB_000390dc;
        }
      }
      else {
        iVar9 = iVar45 * size;
        paVar38 = base + iVar9;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
        iVar42 = (iVar45 + -1) * size;
        paVar35 = base + iVar42;
        uVar5 = (*compare)(paVar38,paVar35);
        uVar31 = uVar5 >> 0x1f;
        if ((!(bool)(bVar46 >> 1 & 1)) && ((int)uVar5 < 0)) {
          puVar6 = base + iVar9 + -1;
          puVar11 = base + iVar42 + -1;
          uVar47 = size;
          do {
            puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar11;
            *puVar11 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
          uVar31 = 1;
        }
        iVar30 = (iVar45 + 1) * size;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
        cVar7 = (*compare)(base + iVar30,paVar38);
        if (cVar7 < 0) {
          uVar5 = uVar31 + 1;
          if ((bool)(bVar46 >> 1 & 1)) {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar38,paVar35);
            if (cVar7 < 0) {
              uVar5 = uVar31 | 2;
            }
          }
          else {
            puVar6 = base + iVar30 + -1;
            puVar11 = base + iVar9 + -1;
            uVar47 = size;
            do {
              puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
              puVar6 = puVar6 + 1;
              uVar1 = *puVar6;
              *puVar6 = *puVar11;
              *puVar11 = uVar1;
              uVar47 = uVar47 - 1;
            } while (uVar47 != 0);
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar38,paVar35);
            if (cVar7 < 0) {
              uVar5 = uVar31 | 2;
              goto LAB_00038d4c;
            }
          }
        }
        else {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
          cVar7 = (*compare)(paVar38,paVar35);
          uVar5 = uVar31;
          if (cVar7 < 0) {
            uVar5 = uVar31 + 1;
            if (!(bool)(bVar46 >> 1 & 1)) {
LAB_00038d4c:
              puVar6 = base + iVar9 + -1;
              puVar11 = base + iVar42 + -1;
              uVar47 = size;
              do {
                puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
                puVar6 = puVar6 + 1;
                uVar1 = *puVar6;
                *puVar6 = *puVar11;
                *puVar11 = uVar1;
                uVar47 = uVar47 - 1;
              } while (uVar47 != 0);
            }
          }
        }
        iVar9 = iVar21 * size;
        paVar36 = base + iVar9;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
        iVar42 = (iVar21 + -1) * size;
        paVar35 = base + iVar42;
        cVar7 = (*compare)(paVar36,paVar35);
        if ((cVar7 < 0) && (uVar5 = uVar5 + 1, !(bool)(bVar46 >> 1 & 1))) {
          puVar6 = base + iVar9 + -1;
          puVar11 = base + iVar42 + -1;
          uVar47 = size;
          do {
            puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar11;
            *puVar11 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
        }
        iVar30 = (iVar21 + 1) * size;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
        cVar7 = (*compare)(base + iVar30,paVar36);
        if (cVar7 < 0) {
          uVar31 = uVar5 + 1;
          if ((bool)(bVar46 >> 1 & 1)) {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar36,paVar35);
            if (cVar7 < 0) {
              uVar31 = uVar5 + 2;
            }
          }
          else {
            puVar6 = base + iVar30 + -1;
            puVar11 = base + iVar9 + -1;
            uVar47 = size;
            do {
              puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
              puVar6 = puVar6 + 1;
              uVar1 = *puVar6;
              *puVar6 = *puVar11;
              *puVar11 = uVar1;
              uVar47 = uVar47 - 1;
            } while (uVar47 != 0);
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar36,paVar35);
            if (cVar7 < 0) {
              uVar31 = uVar5 + 2;
              goto LAB_00038e7c;
            }
          }
        }
        else {
          cVar7 = (*compare)(paVar36,paVar35);
          uVar31 = uVar5;
          if (cVar7 < 0) {
            uVar31 = uVar5 + 1;
            if (!(bool)(bVar46 >> 1 & 1)) {
LAB_00038e7c:
              puVar6 = base + iVar9 + -1;
              puVar11 = base + iVar42 + -1;
              uVar47 = size;
              do {
                puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
                puVar6 = puVar6 + 1;
                uVar1 = *puVar6;
                *puVar6 = *puVar11;
                *puVar11 = uVar1;
                uVar47 = uVar47 - 1;
              } while (uVar47 != 0);
            }
          }
        }
        iVar9 = (iVar24 + -1) * size;
        paVar35 = base + iVar15;
        paVar32 = base + iVar9;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
        cVar7 = (*compare)(paVar35,paVar32);
        if ((cVar7 < 0) && (uVar31 = uVar31 + 1, !(bool)(bVar46 >> 1 & 1))) {
          puVar6 = base + iVar15 + -1;
          puVar11 = base + iVar9 + -1;
          uVar47 = size;
          do {
            puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar11;
            *puVar11 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
        }
        iVar24 = (iVar24 + 1) * size;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
        cVar7 = (*compare)(base + iVar24,paVar35);
        if (cVar7 < 0) {
          uVar5 = uVar31 + 1;
          if (!(bool)(bVar46 >> 1 & 1)) {
            puVar6 = base + iVar24 + -1;
            puVar11 = base + iVar15 + -1;
            uVar47 = size;
            do {
              puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
              puVar6 = puVar6 + 1;
              uVar1 = *puVar6;
              *puVar6 = *puVar11;
              *puVar11 = uVar1;
              uVar47 = uVar47 - 1;
            } while (uVar47 != 0);
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar35,paVar32);
            if (cVar7 < 0) {
              uVar5 = uVar31 + 2;
              goto LAB_00039088;
            }
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar36,paVar38);
            if (cVar7 < 0) {
              uVar5 = uVar31 + 2;
              goto LAB_000390dc;
            }
          }
          else {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar35,paVar32);
            if (cVar7 < 0) {
              uVar5 = uVar31 + 2;
            }
LAB_00039040:
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar36,paVar38);
            uVar5 = uVar5 - (cVar7 >> 0x1f);
          }
        }
        else {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
          cVar7 = (*compare)(paVar35,paVar32);
          if (-1 < cVar7) goto LAB_00038f54;
          uVar5 = uVar31 + 1;
          if ((bool)(bVar46 >> 1 & 1)) goto LAB_00039040;
LAB_00039088:
          puVar6 = base + iVar15 + -1;
          puVar11 = base + iVar9 + -1;
          uVar47 = size;
          do {
            puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar11;
            *puVar11 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
          cVar7 = (*compare)(paVar36,paVar38);
          if (-1 < cVar7) goto LAB_000390fc;
          uVar5 = uVar5 + 1;
LAB_000390dc:
          puVar6 = paVar36 + -1;
          puVar11 = paVar38 + -1;
          uVar47 = size;
          do {
            puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar11;
            *puVar11 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
        }
      }
LAB_000390fc:
      uVar28 = uVar25 & 0xffffffff;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
      cVar7 = (*compare)(base + iVar15,paVar36);
      if (cVar7 < 0) {
        uVar5 = uVar5 + 1;
        if ((bool)(bVar46 >> 1 & 1)) {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
          cVar7 = (*compare)(paVar36,paVar38);
          if (cVar7 < 0) goto LAB_0003922c;
        }
        else {
          puVar11 = paVar36 + -1;
          puVar6 = base + iVar15 + -1;
          uVar47 = size;
          do {
            puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar11;
            *puVar11 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
          cVar7 = (*compare)(paVar36,paVar38);
          if (cVar7 < 0) goto LAB_00039178;
        }
LAB_0003920c:
        if ((uVar5 == 0) && ((bVar33 & bVar22 & 1) != 0)) {
LAB_00039940:
          bVar10 = partialInsertionSort__func_73(uVar48,uVar20,&cStack_310);
          if (bVar10) goto LAB_00039b78;
        }
      }
      else {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
        cVar7 = (*compare)(paVar36,paVar38);
        if (-1 < cVar7) goto LAB_0003920c;
        if (!(bool)(bVar46 >> 1 & 1)) {
LAB_00039178:
          puVar6 = paVar36 + -1;
          puVar11 = paVar38 + -1;
          uVar47 = size;
          do {
            puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar11;
            *puVar11 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
          if (uVar5 != 0xb) goto LAB_00039250;
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: usize j@[???] */
          uVar40 = uVar19 - 1;
          iVar21 = size * (int)uVar40;
          iVar24 = size * uVar48;
          paVar35 = base;
          uVar47 = size;
          uVar37 = uVar28;
          do {
            do {
                    /* Unresolved local var: u8 tmp@[???] */
              uVar1 = paVar35[iVar24];
              paVar35[iVar24] = paVar35[iVar21];
              paVar35[iVar21] = uVar1;
              uVar47 = uVar47 - 1;
              paVar35 = paVar35 + 1;
            } while (uVar47 != 0);
            uVar37 = uVar37 + 1;
            uVar40 = uVar40 - 1;
            iVar21 = iVar21 - size;
            iVar24 = iVar24 + size;
            paVar35 = base;
            uVar47 = size;
          } while ((uVar37 & 0xffffffff) < (uVar40 & 0xffffffff));
LAB_0003923c:
          iVar21 = (uVar20 - 1) - uVar29;
          if ((bVar33 & bVar22 & 1) == 0) goto LAB_00039250;
          goto LAB_00039940;
        }
LAB_0003922c:
        if (uVar5 == 0xb) goto LAB_0003923c;
      }
LAB_00039250:
      iVar21 = iVar21 * size;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
      if ((uVar28 == 0) ||
         (cVar7 = (*compare)(base + (int)(uVar28 - 1) * size,base + iVar21), cVar7 < 0)) {
                    /* Unresolved local var: u8[64] offsets_l@[???]
                       Unresolved local var: u8[64] offsets_r@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: usize j@[???]
                       Unresolved local var: usize offsets_r_base@[???]
                       Unresolved local var: usize offsets_l_base@[???]
                       Unresolved local var: usize num_l@[???]
                       Unresolved local var: usize num_r@[???]
                       Unresolved local var: usize start_l@[???]
                       Unresolved local var: usize start_r@[???] */
        iVar24 = uVar48 * size;
        paVar35 = base;
        uVar20 = size;
        if (!(bool)(bVar46 >> 1 & 1)) {
          do {
                    /* Unresolved local var: u8 tmp@[???] */
            uVar1 = paVar35[iVar24];
            paVar35[iVar24] = paVar35[iVar21];
            paVar35[iVar21] = uVar1;
            uVar20 = uVar20 - 1;
            paVar35 = paVar35 + 1;
          } while (uVar20 != 0);
        }
        paVar36 = base + iVar24;
        uVar37 = uVar19 - 1;
        uVar27 = uVar19 - uVar28;
        paVar38 = base + size * (uVar48 + 1);
        lVar4 = 0;
        uVar40 = uVar28 - 1;
        paVar35 = paVar36;
        do {
          uVar43 = uVar40;
          lVar2 = lVar4;
          uVar27 = uVar27 - 1;
          uVar34 = uVar19;
          if ((uVar27 & 0xffffffff) == 0) goto LAB_000394d4;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
          cVar7 = (*compare)(paVar38,paVar36);
          uVar40 = uVar43 + 1;
          paVar35 = paVar35 + size;
          paVar38 = paVar38 + size;
          lVar4 = lVar2 + 1;
        } while (cVar7 < 0);
        if ((uVar40 & 0xffffffff) < (uVar37 & 0xffffffff)) {
          paVar38 = base + size * (int)uVar37;
          uVar28 = (~uVar28 + uVar19) - lVar2;
          do {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar38,paVar36);
            if (cVar7 < 0) break;
            uVar28 = uVar28 - 1;
            uVar37 = uVar37 - 1;
            paVar38 = paVar38 + iVar23;
          } while ((uVar28 & 0xffffffff) != 0);
        }
        if ((uVar40 & 0xffffffff) < (uVar37 & 0xffffffff)) {
          if (!(bool)(bVar46 >> 1 & 1)) {
            iVar21 = (int)uVar37 * size;
            iVar15 = 0;
            uVar48 = size;
            do {
                    /* Unresolved local var: u8 * bb@[DW_OP_breg3(r3): 0; DW_OP_breg4(r4): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u8 tmp@[???] */
              uVar1 = paVar35[iVar15];
              paVar35[iVar15] = base[iVar15 + iVar21];
              base[iVar15 + iVar21] = uVar1;
              iVar15 = iVar15 + 1;
              uVar48 = uVar48 - 1;
            } while (uVar48 != 0);
          }
          uVar43 = uVar43 + 3;
          uVar37 = uVar37 - 1;
          if ((uVar37 & 0xffffffff) < (uVar43 & 0xffffffff)) {
LAB_000394c4:
            if (!(bool)(bVar46 >> 1 & 1)) {
              iVar9 = (int)uVar37;
LAB_000399cc:
              paVar35 = base;
              uVar48 = size;
              do {
                    /* Unresolved local var: u8 tmp@[???] */
                uVar1 = paVar35[iVar9 * size];
                paVar35[iVar9 * size] = paVar35[iVar24];
                paVar35[iVar24] = uVar1;
                paVar35 = paVar35 + 1;
                uVar48 = uVar48 - 1;
              } while (uVar48 != 0);
            }
          }
          else {
            uVar28 = 0;
            uVar26 = 0;
            uVar34 = 0;
            uVar27 = 0;
            uVar18 = uVar37;
            uVar40 = uVar43;
            do {
                    /* Unresolved local var: usize num_unknown@[???]
                       Unresolved local var: u7 left_split@[???]
                       Unresolved local var: u7 right_split@[???]
                       Unresolved local var: u32 num@[???] */
              bVar10 = (uVar26 & 0xffffffff) == 0;
              uVar41 = (uVar37 - uVar40) + 1;
              uVar3 = uVar27;
              uVar44 = uVar34;
              if ((uVar28 & 0xffffffff) == 0) {
                uVar28 = (ulonglong)((uint)uVar41 >> ((int)uVar26 == 0));
                if (uVar28 < 0x40) {
                  uVar41 = uVar41 - uVar28;
                  uVar13 = uVar28;
                }
                else {
                  uVar13 = 0x40;
                  uVar41 = (uVar37 - uVar40) - 0x3f;
                }
                if (0x3f < (uVar41 & 0xffffffff)) {
                  uVar41 = 0x40;
                }
                if (!bVar10) {
                  uVar41 = 0;
                }
                if (uVar28 != 0) {
                  uVar28 = 0;
                  paVar35 = base + size * (int)uVar40;
                  bVar22 = 0;
                  uVar44 = uVar13;
                  do {
                    /* Unresolved local var: usize k@[???]
                       Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
                    abStack_101[(int)uVar28 + 1] = bVar22;
                    uVar29 = (*compare)(paVar35,paVar36);
                    uVar44 = uVar44 - 1;
                    bVar22 = bVar22 + 1;
                    uVar28 = uVar28 + ((~(ulonglong)uVar29 & 0xffffffff) >> 0x1f);
                    paVar35 = paVar35 + size;
                  } while ((uVar44 & 0xffffffff) != 0);
                  uVar40 = uVar13 + (uVar40 & 0xffffffff);
                  uVar44 = uVar34 & 0xffffffff;
                  uVar3 = uVar27 & 0xffffffff;
                  goto joined_r0x00039898;
                }
                uVar28 = 0;
                if ((uVar41 & 0xffffffff) != 0) goto LAB_0003964c;
LAB_0003989c:
                uVar41 = 0;
                uVar13 = uVar28;
                uVar27 = uVar3;
                uVar34 = uVar44;
                if ((uVar26 & 0xffffffff) <= (uVar28 & 0xffffffff)) {
LAB_000396e8:
                  uVar13 = uVar26;
                  uVar27 = uVar3;
                  uVar34 = uVar44;
                }
              }
              else {
                if (0x3f < (uVar41 & 0xffffffff)) {
                  uVar41 = 0x40;
                }
                if (bVar10) {
joined_r0x00039898:
                  if ((uVar41 & 0xffffffff) == 0) goto LAB_0003989c;
LAB_0003964c:
                  bVar22 = 0;
                  paVar35 = base + size * (int)uVar37;
                  uVar44 = uVar41;
                  do {
                    /* Unresolved local var: usize k@[???]
                       Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
                    abStack_c1[(int)uVar26 + 1] = bVar22;
                    uVar29 = (*compare)(paVar35,paVar36);
                    uVar44 = uVar44 - 1;
                    bVar22 = bVar22 + 1;
                    uVar26 = (uVar29 >> 0x1f) + uVar26;
                    paVar35 = paVar35 + iVar23;
                  } while ((uVar44 & 0xffffffff) != 0);
                  uVar37 = uVar37 & 0xffffffff;
                  uVar40 = uVar40 & 0xffffffff;
                  uVar3 = uVar27 & 0xffffffff;
                  uVar44 = uVar34 & 0xffffffff;
                  uVar13 = uVar28;
                  uVar27 = uVar27 & 0xffffffff;
                  uVar34 = uVar34 & 0xffffffff;
                  if ((uVar26 & 0xffffffff) <= (uVar28 & 0xffffffff)) goto LAB_000396e8;
                }
                else {
                  uVar41 = 0;
                  uVar13 = uVar28;
                  if ((uVar26 & 0xffffffff) <= (uVar28 & 0xffffffff)) goto LAB_000396e8;
                }
              }
              iVar21 = (int)uVar27;
              if (((uVar13 & 0xffffffff) != 0) && (!(bool)(bVar46 >> 1 & 1))) {
                uVar44 = 0;
                do {
                    /* Unresolved local var: usize m@[DW_OP_reg7(r7)] */
                  iVar15 = ((int)uVar43 + (uint)abStack_101[(int)uVar44 + (int)uVar34 + 1]) * size;
                  iVar45 = ((int)uVar18 - (uint)abStack_c1[(int)uVar44 + iVar21 + 1]) * size;
                  paVar35 = base;
                  uVar48 = size;
                  do {
                    /* Unresolved local var: u8 tmp@[???] */
                    uVar1 = paVar35[iVar15];
                    paVar35[iVar15] = paVar35[iVar45];
                    paVar35[iVar45] = uVar1;
                    paVar35 = paVar35 + 1;
                    uVar48 = uVar48 - 1;
                  } while (uVar48 != 0);
                  uVar44 = uVar44 + 1;
                } while ((uVar44 & 0xffffffff) != (uVar13 & 0xffffffff));
              }
              uVar28 = uVar28 - uVar13;
              uVar44 = uVar13 + uVar34;
              uVar34 = uVar44;
              if (uVar28 == 0) {
                uVar34 = 0;
                uVar43 = uVar40;
              }
              uVar26 = uVar26 - uVar13;
              bVar10 = uVar26 == 0;
              uVar3 = 0;
              if (!bVar10) {
                uVar3 = uVar13 + uVar27;
              }
              uVar27 = uVar3;
              uVar3 = uVar37 - uVar41;
              if (!bVar10) {
                uVar3 = uVar18;
              }
              uVar37 = uVar37 - uVar41;
              uVar18 = uVar3;
            } while ((uVar40 & 0xffffffff) <= (uVar37 & 0xffffffff));
            if (uVar28 != 0) {
              if ((bool)(bVar46 >> 1 & 1)) {
                uVar37 = uVar37 - uVar28;
                uVar40 = uVar37 + 1;
              }
              else {
                iVar15 = size * (int)uVar37;
                do {
                  uVar40 = uVar37;
                  iVar45 = (int)uVar28;
                  uVar28 = uVar28 - 1;
                  iVar45 = ((int)uVar43 + (uint)abStack_101[iVar45 + (int)uVar44]) * size;
                  paVar35 = base;
                  uVar48 = size;
                  do {
                    /* Unresolved local var: u8 tmp@[???] */
                    uVar1 = paVar35[iVar45];
                    paVar35[iVar45] = paVar35[iVar15];
                    paVar35[iVar15] = uVar1;
                    paVar35 = paVar35 + 1;
                    uVar48 = uVar48 - 1;
                  } while (uVar48 != 0);
                  uVar37 = uVar40 - 1;
                  iVar15 = iVar15 - size;
                } while ((uVar28 & 0xffffffff) != 0);
              }
            }
            uVar34 = uVar19 & 0xffffffff;
            if (bVar10) goto LAB_000394c4;
            uVar34 = uVar19 & 0xffffffff;
            if (!(bool)(bVar46 >> 1 & 1)) {
              iVar15 = size * (int)uVar40;
              do {
                uVar37 = uVar40;
                iVar45 = (int)uVar26;
                iVar9 = (int)uVar37;
                uVar26 = uVar26 - 1;
                iVar45 = ((int)uVar3 - (uint)abStack_c1[iVar45 + (int)uVar13 + iVar21]) * size;
                paVar35 = base;
                uVar48 = size;
                do {
                    /* Unresolved local var: u8 tmp@[???] */
                  uVar1 = paVar35[iVar45];
                  paVar35[iVar45] = paVar35[iVar15];
                  paVar35[iVar15] = uVar1;
                  paVar35 = paVar35 + 1;
                  uVar48 = uVar48 - 1;
                } while (uVar48 != 0);
                iVar15 = iVar15 + size;
                uVar40 = uVar37 + 1;
              } while ((uVar26 & 0xffffffff) != 0);
              goto LAB_000399cc;
            }
            uVar37 = (uVar26 + uVar40) - 1;
          }
          bVar22 = 0;
        }
        else {
LAB_000394d4:
          bVar22 = 1;
          if (!(bool)(bVar46 >> 1 & 1)) {
            iVar21 = (int)uVar37 * size;
            paVar35 = base;
            uVar48 = size;
            do {
                    /* Unresolved local var: u8 tmp@[???] */
              uVar1 = paVar35[iVar21];
              paVar35[iVar21] = paVar35[iVar24];
              paVar35[iVar24] = uVar1;
              paVar35 = paVar35 + 1;
              uVar48 = uVar48 - 1;
            } while (uVar48 != 0);
          }
        }
        uVar25 = uVar25 & 0xffffffff;
        uVar19 = uVar37 + 1;
        bVar10 = (uVar37 - uVar25 & 0xffffffff) < (uVar34 - uVar19 & 0xffffffff);
        bVar33 = 1;
        bVar14 = 1;
        if (bVar10) {
          bVar14 = 0;
          if (!bVar10) goto LAB_00039a68;
LAB_00039a24:
          bVar16 = 1;
          if (bVar10) goto LAB_00039a70;
LAB_00039a28:
          if ((uVar34 - uVar19 & 0xffffffff) < (uVar39 & 0xffffffff) >> 3) goto LAB_00039a80;
LAB_00039a3c:
          bVar17 = 1;
          if (bVar10) goto LAB_00039a8c;
LAB_00039a44:
          uVar28 = uVar19;
          if (!bVar10) goto LAB_00039a90;
LAB_00039a4c:
          uVar25 = uVar19;
          if (bVar10) goto LAB_00039a9c;
LAB_00039a54:
          uVar29 = (uint)uVar25;
          uVar19 = uVar34;
        }
        else {
          if (bVar10) goto LAB_00039a24;
LAB_00039a68:
          bVar16 = 0;
          if (!bVar10) goto LAB_00039a28;
LAB_00039a70:
          if ((uVar39 & 0xffffffff) >> 3 <= (uVar37 - uVar25 & 0xffffffff)) goto LAB_00039a3c;
LAB_00039a80:
          bVar17 = 0;
          if (!bVar10) goto LAB_00039a44;
LAB_00039a8c:
          uVar28 = uVar25;
          if (bVar10) goto LAB_00039a4c;
LAB_00039a90:
          if (!bVar10) goto LAB_00039a54;
LAB_00039a9c:
          uVar29 = (uint)uVar25;
          uVar19 = uVar37;
        }
        if (!bVar10) {
          uVar34 = uVar37;
        }
        iVar21 = iVar8 * 0x10;
        iVar24 = iVar8 + 1;
        auStack_300[iVar8 * 4] = uVar29;
        auStack_300[iVar8 * 4 + 1] = (uint)uVar34;
        auStack_300[iVar8 * 4 + 2] = uStack_32c;
        abStack_2f4[iVar21] = bVar14 & bVar12;
        bVar12 = bVar16 & bVar12;
        abStack_2f4[iVar21 + 1] = bVar17;
        abStack_2f4[iVar21 + 2] = bVar22;
      }
      else {
                    /* Unresolved local var: usize j@[???]
                       Unresolved local var: usize i@[???] */
        iVar15 = uVar48 * size;
        paVar38 = base + iVar15;
        paVar35 = base;
        uVar48 = size;
        iVar24 = iVar8;
        if ((bool)(bVar46 >> 1 & 1)) {
          uVar40 = uVar19 - 1;
          uVar25 = uVar28;
          uVar39 = uVar28;
          uVar37 = uVar19;
          if ((uVar40 & 0xffffffff) < uVar28) goto LAB_00039528;
          do {
            uVar25 = uVar28;
            uVar39 = uVar40;
LAB_00039528:
            do {
              uVar27 = (uVar39 - uVar25) + 1;
              lVar4 = 0;
              uVar28 = uVar25;
              do {
                uVar43 = uVar28;
                lVar2 = lVar4;
                uVar27 = uVar27 - 1;
                if ((uVar27 & 0xffffffff) == 0) {
                  uVar28 = uVar39 + 1;
                  goto LAB_00038be0;
                }
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
                uVar28 = uVar43 + 1;
                cVar7 = (*compare)(paVar38,base);
                lVar4 = lVar2 + 1;
              } while (-1 < cVar7);
              if ((uVar40 & 0xffffffff) <= (uVar43 & 0xffffffff)) goto LAB_00038be0;
              uVar25 = (~uVar25 + uVar37) - lVar2;
              uVar37 = uVar40;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
              while (cVar7 = (*compare)(paVar38,base), cVar7 < 0) {
                uVar25 = uVar25 - 1;
                uVar37 = uVar37 - 1;
                if ((uVar25 & 0xffffffff) == 0) goto LAB_00038be0;
              }
              uVar40 = uVar37 - 1;
              uVar25 = uVar28;
              uVar39 = uVar28;
            } while ((uVar40 & 0xffffffff) < (uVar28 & 0xffffffff));
          } while( true );
        }
        do {
                    /* Unresolved local var: u8 tmp@[???] */
          uVar1 = paVar35[iVar15];
          paVar35[iVar15] = paVar35[iVar21];
          paVar35[iVar21] = uVar1;
          uVar48 = uVar48 - 1;
          paVar35 = paVar35 + 1;
        } while (uVar48 != 0);
        uVar25 = uVar28;
        uVar39 = uVar19;
        while( true ) {
          uVar37 = uVar39 - 1;
          lVar4 = 0;
          if (uVar25 <= uVar37) {
            lVar4 = uVar37 - uVar25;
          }
          paVar35 = base + size * (int)uVar25;
          uVar40 = lVar4 + 1;
          paVar36 = base + size * ((int)uVar25 + 1);
          lVar4 = 0;
          uVar28 = uVar25;
          do {
            uVar27 = uVar28;
            lVar2 = lVar4;
            uVar40 = uVar40 - 1;
            uVar28 = uVar27 + 1;
            if ((uVar40 & 0xffffffff) == 0) goto LAB_00038be0;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
            cVar7 = (*compare)(paVar38,paVar36);
            paVar35 = paVar35 + size;
            paVar36 = paVar36 + size;
            lVar4 = lVar2 + 1;
          } while (-1 < cVar7);
          if ((uVar37 & 0xffffffff) <= (uVar27 & 0xffffffff)) break;
          paVar36 = base + size * (int)uVar37;
          uVar25 = (~uVar25 + uVar39) - lVar2;
          uVar39 = uVar37;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
          while (cVar7 = (*compare)(paVar38,paVar36), cVar7 < 0) {
            uVar25 = uVar25 - 1;
            uVar39 = uVar39 - 1;
            paVar36 = paVar36 + iVar23;
            if ((uVar25 & 0xffffffff) == 0) goto LAB_00038be0;
          }
          iVar21 = 0;
          uVar48 = size;
          do {
                    /* Unresolved local var: u8 tmp@[???] */
            uVar1 = paVar35[iVar21];
            paVar35[iVar21] = paVar36[iVar21];
            paVar36[iVar21] = uVar1;
            iVar21 = iVar21 + 1;
            uVar48 = uVar48 - 1;
          } while (uVar48 != 0);
          uVar25 = uVar28;
        }
      }
LAB_00038be0:
      uVar25 = uVar28;
      iVar8 = iVar24;
      uVar39 = uVar19 - uVar28;
    }
    if ((bVar12 & 1) == 0) {
                    /* Unresolved local var: usize i@[???] */
      uVar39 = uVar25 + 1;
      if ((uVar39 & 0xffffffff) < (uVar19 & 0xffffffff)) {
        if ((bool)(bVar46 >> 1 & 1)) {
          do {
            do {
              cVar7 = (*compare)(base,base);
            } while (cVar7 < 0);
            uVar39 = uVar39 + 1;
          } while ((uVar39 & 0xffffffff) != (uVar19 & 0xffffffff));
        }
        else {
                    /* Unresolved local var: usize j@[???] */
          iVar24 = size * uVar48;
          iVar21 = size * (int)uVar39;
          do {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
            iVar9 = (*compare)(base + (int)uVar39 * size,base + (int)uVar25 * size);
            iVar15 = iVar21;
            iVar45 = iVar24;
            while( true ) {
              paVar35 = base;
              uVar48 = size;
              if (-1 < iVar9) break;
              do {
                    /* Unresolved local var: u8 tmp@[???] */
                uVar1 = paVar35[iVar15];
                paVar35[iVar15] = paVar35[iVar45];
                paVar35[iVar45] = uVar1;
                uVar48 = uVar48 - 1;
                paVar35 = paVar35 + 1;
              } while (uVar48 != 0);
              iVar9 = (int)uVar25;
              uVar25 = uVar25 - 1;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
              iVar9 = (*compare)(base + iVar9 * size,base + (int)uVar25 * size);
              iVar45 = iVar45 - size;
              iVar15 = iVar15 - size;
            }
            uVar28 = uVar39 + 1;
            iVar24 = iVar24 + size;
            iVar21 = iVar21 + size;
            uVar25 = uVar39;
            uVar39 = uVar28;
          } while ((uVar28 & 0xffffffff) != (uVar19 & 0xffffffff));
        }
      }
    }
    else {
                    /* Unresolved local var: usize i@[???] */
      uVar39 = uVar25 + 1;
      if ((uVar39 & 0xffffffff) < (uVar19 & 0xffffffff)) {
        if ((bool)(bVar46 >> 1 & 1)) {
          uVar28 = uVar25;
          do {
            uVar37 = uVar28;
            if ((uVar25 & 0xffffffff) < (uVar39 & 0xffffffff)) {
              do {
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr *
                       cmp@[DW_OP_reg29(r29)] */
                cVar7 = (*compare)(base,base);
                if (-1 < cVar7) break;
                uVar40 = uVar37 & 0xffffffff;
                uVar37 = uVar37 - 1;
              } while ((uVar25 & 0xffffffff) < uVar40);
            }
            uVar39 = uVar39 + 1;
            uVar28 = uVar28 + 1;
          } while ((uVar39 & 0xffffffff) != (uVar19 & 0xffffffff));
        }
        else {
                    /* Unresolved local var: usize j@[???] */
          paVar38 = base + size * uVar48;
          paVar35 = base + size * (int)uVar39;
          do {
            if ((uVar25 & 0xffffffff) < (uVar39 & 0xffffffff)) {
              uVar28 = uVar39;
              paVar36 = paVar35;
              paVar32 = paVar38;
              do {
                iVar21 = (int)uVar28;
                uVar28 = uVar28 - 1;
                    /* Unresolved local var: _func_c_int_anyopaque_ptr_anyopaque_ptr * cmp@[???] */
                cVar7 = (*compare)(base + iVar21 * size,base + (int)uVar28 * size);
                if (-1 < cVar7) break;
                iVar21 = 0;
                uVar48 = size;
                do {
                    /* Unresolved local var: u8 tmp@[???] */
                  uVar1 = paVar36[iVar21];
                  paVar36[iVar21] = paVar32[iVar21];
                  paVar32[iVar21] = uVar1;
                  iVar21 = iVar21 + 1;
                  uVar48 = uVar48 - 1;
                } while (uVar48 != 0);
                paVar32 = paVar32 + iVar23;
                paVar36 = paVar36 + iVar23;
              } while ((uVar25 & 0xffffffff) < (uVar28 & 0xffffffff));
            }
            uVar39 = uVar39 + 1;
            paVar38 = paVar38 + size;
            paVar35 = paVar35 + size;
          } while ((uVar39 & 0xffffffff) != (uVar19 & 0xffffffff));
        }
      }
    }
LAB_00039b78:
                    /* Unresolved local var: struct_{_usize,_u1_} ov@[???] */
    iVar21 = iVar8 + -1;
    if (iVar8 == 0) {
      return;
    }
    iVar8 = iVar21 * 0x10;
    uVar25 = (ulonglong)auStack_300[iVar21 * 4];
    uStack_32c = auStack_300[iVar21 * 4 + 2];
    uVar19 = (ulonglong)auStack_300[iVar21 * 4 + 1];
    bVar22 = abStack_2f4[iVar8 + 2];
    bVar33 = abStack_2f4[iVar8 + 1];
    bVar12 = abStack_2f4[iVar8];
  } while( true );
}

