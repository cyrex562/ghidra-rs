
/* WARNING: Type propagation algorithm not settling */

void qsort_r(anyopaque *base,usize n,usize size,
            _func_c_int_anyopaque_ptr_anyopaque_ptr__ptranyopaque *compare,__anyopaque arg)

{
  undefined1 uVar1;
  uint uVar5;
  undefined1 *puVar6;
  longlong lVar2;
  ulonglong uVar3;
  uint uVar7;
  c_int cVar8;
  int iVar9;
  longlong lVar4;
  byte bVar12;
  undefined1 *puVar10;
  undefined4 uVar11;
  ulonglong uVar13;
  byte bVar14;
  byte bVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  int iVar18;
  byte bVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  usize uVar23;
  byte bVar24;
  ulonglong uVar25;
  int iVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  byte bVar32;
  uint uVar30;
  anyopaque *paVar31;
  ulonglong uVar29;
  anyopaque *paVar34;
  anyopaque *paVar35;
  ulonglong uVar33;
  anyopaque *paVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  int iVar39;
  ulonglong uVar40;
  int iVar44;
  ulonglong uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  bool bVar45;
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
  uint uStack_32c;
  uint uStack_31c;
  int iStack_314;
  c_stdlib_qsort_r_Context cStack_310;
  uint uStack_300;
  usize uStack_2fc;
  uint uStack_2f8;
  byte abStack_2f4 [499];
  byte abStack_101 [64];
  byte abStack_c1 [117];
  uint uStack_4c;
  
  uStack_4c = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
              (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
              (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
              | (uint)(in_cr7 & 0xf);
                    /* Unresolved local var: sort.pdq.Range[32] stack@[???]
                       Unresolved local var: u5 max_limit@[???]
                       Unresolved local var: sort.pdq.Range range@[???]
                       Unresolved local var: usize top@[???] */
  uStack_32c = 0;
  if (n != 0) {
    uStack_32c = (uint)LZCOUNT(n) ^ 0x1f;
  }
  iVar20 = -size;
  bVar46 = (size == 0) << 1;
  iVar22 = 0;
  bVar32 = 1;
  uVar25 = 0;
  bVar24 = 1;
  bVar12 = 1;
  cStack_310.base = base;
  cStack_310.size = size;
  cStack_310.compare = compare;
  cStack_310.arg = arg;
  do {
                    /* Unresolved local var: usize smaller_end_exclusive_offset@[???]
                       Unresolved local var: usize larger_start_offset@[???]
                       Unresolved local var: usize smaller_start_offset@[???]
                       Unresolved local var: bool was_balanced@[???]
                       Unresolved local var: bool left_is_smaller@[???]
                       Unresolved local var: bool was_partitioned@[???]
                       Unresolved local var: usize mid@[???]
                       Unresolved local var: usize larger_end_exclusive_offset@[???]
                       Unresolved local var: bool larger_is_leftmost@[???]
                       Unresolved local var: bool smaller_is_leftmost@[???]
                       Unresolved local var: usize len@[???]
                       Unresolved local var: usize pivot@[???]
                       Unresolved local var: sort.pdq.Hint hint@[???]
                       Unresolved local var: usize left_len@[???]
                       Unresolved local var: usize right_len@[???]
                       Unresolved local var: usize balanced_threshold@[???]
                       Unresolved local var: usize smaller_len@[???] */
    uVar40 = n - uVar25;
    uVar37 = (ulonglong)n;
    while (uStack_31c = (uint)uVar25, 0x18 < (uVar40 & 0xffffffff)) {
      uVar23 = (usize)uVar37;
      if (uStack_32c == 0) {
                    /* Unresolved local var: usize i@[???] */
        uVar40 = ((uVar40 & 0xffffffff) >> 1) + uVar25;
        do {
          uVar40 = uVar40 - 1;
                    /* Unresolved local var: usize cur@[???]
                       Unresolved local var: usize child@[???]
                       Unresolved local var: usize next_child@[???] */
          uVar28 = uVar40 - uVar25;
          if (-1 < (longlong)uVar28) {
            if ((bool)(bVar46 >> 1 & 1)) {
              while( true ) {
                lVar4 = (uVar28 & 0x7fffffff) * 2 + uVar25;
                uVar28 = lVar4 + 1;
                if ((uVar37 & 0xffffffff) <= (uVar28 & 0xffffffff)) break;
                uVar43 = lVar4 + 2;
                if ((uVar43 & 0xffffffff) < (uVar37 & 0xffffffff)) {
                  cVar8 = (*compare)(base,base,arg);
                  if (-1 < cVar8) {
                    uVar43 = uVar28;
                  }
                  uVar28 = uVar43;
                }
                cVar8 = (*compare)(base,base,arg);
                if ((cVar8 < 0) || (uVar28 = uVar28 - uVar25, (longlong)uVar28 < 0)) break;
              }
            }
            else {
              uVar43 = uVar40;
              do {
                lVar4 = (uVar28 & 0x7fffffff) * 2 + uVar25;
                uVar16 = lVar4 + 1;
                if ((uVar37 & 0xffffffff) <= (uVar16 & 0xffffffff)) break;
                uVar28 = lVar4 + 2;
                if ((uVar28 & 0xffffffff) < (uVar37 & 0xffffffff)) {
                  cVar8 = (*compare)(base + (int)uVar16 * size,base + (int)uVar28 * size,arg);
                  if (-1 < cVar8) {
                    uVar28 = uVar16;
                  }
                  uVar16 = uVar28;
                }
                iVar18 = (int)uVar16 * size;
                iVar26 = (int)uVar43 * size;
                cVar8 = (*compare)(base + iVar18,base + iVar26,arg);
                paVar34 = base;
                uVar47 = size;
                if (cVar8 < 0) break;
                do {
                    /* Unresolved local var: u8 tmp@[???] */
                  uVar1 = paVar34[iVar18];
                  paVar34[iVar18] = paVar34[iVar26];
                  paVar34[iVar26] = uVar1;
                  uVar47 = uVar47 - 1;
                  paVar34 = paVar34 + 1;
                } while (uVar47 != 0);
                uVar28 = uVar16 - uVar25;
                uVar43 = uVar16;
              } while (-1 < (longlong)uVar28);
            }
          }
        } while ((uVar25 & 0xffffffff) < (uVar40 & 0xffffffff));
        if ((bool)(bVar46 >> 1 & 1)) {
          do {
            uVar37 = uVar37 - 1;
            uVar40 = 0;
            while( true ) {
                    /* Unresolved local var: usize cur@[???]
                       Unresolved local var: usize child@[???]
                       Unresolved local var: usize next_child@[???] */
              lVar4 = (uVar40 & 0x7fffffff) * 2 + uVar25;
              uVar40 = lVar4 + 1;
              if ((uVar37 & 0xffffffff) <= (uVar40 & 0xffffffff)) break;
              uVar28 = lVar4 + 2;
              if ((uVar28 & 0xffffffff) < (uVar37 & 0xffffffff)) {
                cVar8 = (*compare)(base,base,arg);
                if (-1 < cVar8) {
                  uVar28 = uVar40;
                }
                uVar40 = uVar28;
              }
              cVar8 = (*compare)(base,base,arg);
              if ((cVar8 < 0) || (uVar40 = uVar40 - uVar25, (longlong)uVar40 < 0)) break;
            }
          } while ((uVar25 & 0xffffffff) < (uVar37 & 0xffffffff));
        }
        else {
          iVar26 = size * (uVar23 - 1);
          do {
            uVar37 = uVar37 - 1;
            paVar34 = base;
            uVar23 = size;
            do {
                    /* Unresolved local var: u8 tmp@[???] */
              uVar1 = paVar34[uStack_31c * size];
              paVar34[uStack_31c * size] = paVar34[iVar26];
              paVar34[iVar26] = uVar1;
              paVar34 = paVar34 + 1;
              uVar23 = uVar23 - 1;
            } while (uVar23 != 0);
            uVar28 = 0;
            uVar40 = uVar25;
            do {
                    /* Unresolved local var: usize cur@[???]
                       Unresolved local var: usize child@[???]
                       Unresolved local var: usize next_child@[???] */
              lVar4 = (uVar28 & 0x7fffffff) * 2 + uVar25;
              uVar43 = lVar4 + 1;
              if ((uVar37 & 0xffffffff) <= (uVar43 & 0xffffffff)) break;
              uVar28 = lVar4 + 2;
              if ((uVar28 & 0xffffffff) < (uVar37 & 0xffffffff)) {
                cVar8 = (*compare)(base + (int)uVar43 * size,base + (int)uVar28 * size,arg);
                if (-1 < cVar8) {
                  uVar28 = uVar43;
                }
                uVar43 = uVar28;
              }
              iVar39 = (int)uVar43 * size;
              iVar18 = (int)uVar40 * size;
              cVar8 = (*compare)(base + iVar39,base + iVar18,arg);
              paVar34 = base;
              uVar23 = size;
              if (cVar8 < 0) break;
              do {
                    /* Unresolved local var: u8 tmp@[???] */
                uVar1 = paVar34[iVar39];
                paVar34[iVar39] = paVar34[iVar18];
                paVar34[iVar18] = uVar1;
                uVar23 = uVar23 - 1;
                paVar34 = paVar34 + 1;
              } while (uVar23 != 0);
              uVar28 = uVar43 - uVar25;
              uVar40 = uVar43;
            } while (-1 < (longlong)uVar28);
            iVar26 = iVar26 - size;
          } while ((uVar25 & 0xffffffff) < (uVar37 & 0xffffffff));
        }
        goto LAB_0003b1c8;
      }
      if ((bVar32 & 1) == 0) {
        breakPatterns__func_70(uStack_31c,uVar23,&cStack_310);
        uStack_32c = uStack_32c - 1;
      }
                    /* Unresolved local var: usize len@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: usize j@[???]
                       Unresolved local var: usize swaps@[???]
                       Unresolved local var: usize k@[???] */
      uVar7 = (uint)((uVar40 & 0xffffffff) >> 1) & 0x7ffffffe;
      iVar26 = (int)((uVar40 & 0xffffffff) >> 2);
      iVar39 = iVar26 + uStack_31c;
      iStack_314 = uVar7 + uStack_31c;
      iVar26 = iVar26 * 3 + uStack_31c;
      iVar18 = iVar26 * size;
      if ((uVar40 & 0xffffffff) < 0x32) {
        uVar30 = 0;
LAB_0003a4f4:
        paVar35 = base + iStack_314 * size;
        paVar36 = base + iVar39 * size;
        cVar8 = (*compare)(paVar35,paVar36,arg);
        uVar5 = uVar30;
        if (cVar8 < 0) {
          uVar5 = uVar30 + 1;
          if (!(bool)(bVar46 >> 1 & 1)) goto LAB_0003a6c4;
        }
      }
      else {
        iVar21 = iVar39 * size;
        paVar36 = base + iVar21;
        iVar9 = (iVar39 + -1) * size;
        paVar34 = base + iVar9;
        uVar5 = (*compare)(paVar36,paVar34,arg);
        uVar30 = uVar5 >> 0x1f;
        if (((int)uVar5 < 0) && (!(bool)(bVar46 >> 1 & 1))) {
          puVar6 = base + iVar21 + -1;
          puVar10 = base + iVar9 + -1;
          uVar47 = size;
          do {
            puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar10;
            *puVar10 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
          uVar30 = 1;
        }
        iVar44 = (iVar39 + 1) * size;
        cVar8 = (*compare)(base + iVar44,paVar36,arg);
        if (cVar8 < 0) {
          uVar5 = uVar30 + 1;
          if ((bool)(bVar46 >> 1 & 1)) {
            cVar8 = (*compare)(paVar36,paVar34,arg);
            if (cVar8 < 0) {
              uVar5 = uVar30 | 2;
            }
          }
          else {
            puVar6 = base + iVar44 + -1;
            puVar10 = base + iVar21 + -1;
            uVar47 = size;
            do {
              puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
              puVar6 = puVar6 + 1;
              uVar1 = *puVar6;
              *puVar6 = *puVar10;
              *puVar10 = uVar1;
              uVar47 = uVar47 - 1;
            } while (uVar47 != 0);
            cVar8 = (*compare)(paVar36,paVar34,arg);
            if (cVar8 < 0) {
              uVar5 = uVar30 | 2;
              goto LAB_0003a2b4;
            }
          }
        }
        else {
          cVar8 = (*compare)(paVar36,paVar34,arg);
          uVar5 = uVar30;
          if (cVar8 < 0) {
            uVar5 = uVar30 + 1;
            if (!(bool)(bVar46 >> 1 & 1)) {
LAB_0003a2b4:
              puVar6 = base + iVar21 + -1;
              puVar10 = base + iVar9 + -1;
              uVar47 = size;
              do {
                puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
                puVar6 = puVar6 + 1;
                uVar1 = *puVar6;
                *puVar6 = *puVar10;
                *puVar10 = uVar1;
                uVar47 = uVar47 - 1;
              } while (uVar47 != 0);
            }
          }
        }
        iVar21 = iStack_314 * size;
        paVar35 = base + iVar21;
        iVar9 = (iStack_314 + -1) * size;
        paVar34 = base + iVar9;
        cVar8 = (*compare)(paVar35,paVar34,arg);
        if ((cVar8 < 0) && (uVar5 = uVar5 + 1, !(bool)(bVar46 >> 1 & 1))) {
          puVar6 = base + iVar21 + -1;
          puVar10 = base + iVar9 + -1;
          uVar47 = size;
          do {
            puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar10;
            *puVar10 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
        }
        iVar44 = (iStack_314 + 1) * size;
        cVar8 = (*compare)(base + iVar44,paVar35,arg);
        if (cVar8 < 0) {
          uVar30 = uVar5 + 1;
          if ((bool)(bVar46 >> 1 & 1)) {
            cVar8 = (*compare)(paVar35,paVar34,arg);
            if (cVar8 < 0) {
              uVar30 = uVar5 + 2;
            }
          }
          else {
            puVar6 = base + iVar44 + -1;
            puVar10 = base + iVar21 + -1;
            uVar47 = size;
            do {
              puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
              puVar6 = puVar6 + 1;
              uVar1 = *puVar6;
              *puVar6 = *puVar10;
              *puVar10 = uVar1;
              uVar47 = uVar47 - 1;
            } while (uVar47 != 0);
            cVar8 = (*compare)(paVar35,paVar34,arg);
            if (cVar8 < 0) {
              uVar30 = uVar5 + 2;
              goto LAB_0003a3f8;
            }
          }
        }
        else {
          cVar8 = (*compare)(paVar35,paVar34,arg);
          uVar30 = uVar5;
          if (cVar8 < 0) {
            uVar30 = uVar5 + 1;
            if (!(bool)(bVar46 >> 1 & 1)) {
LAB_0003a3f8:
              puVar6 = base + iVar21 + -1;
              puVar10 = base + iVar9 + -1;
              uVar47 = size;
              do {
                puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
                puVar6 = puVar6 + 1;
                uVar1 = *puVar6;
                *puVar6 = *puVar10;
                *puVar10 = uVar1;
                uVar47 = uVar47 - 1;
              } while (uVar47 != 0);
            }
          }
        }
        iVar21 = (iVar26 + -1) * size;
        paVar34 = base + iVar18;
        paVar31 = base + iVar21;
        cVar8 = (*compare)(paVar34,paVar31,arg);
        if ((cVar8 < 0) && (uVar30 = uVar30 + 1, !(bool)(bVar46 >> 1 & 1))) {
          puVar6 = base + iVar18 + -1;
          puVar10 = base + iVar21 + -1;
          uVar47 = size;
          do {
            puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar10;
            *puVar10 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
        }
        iVar26 = (iVar26 + 1) * size;
        cVar8 = (*compare)(base + iVar26,paVar34,arg);
        if (cVar8 < 0) {
          uVar5 = uVar30 + 1;
          if (!(bool)(bVar46 >> 1 & 1)) {
            puVar6 = base + iVar26 + -1;
            puVar10 = base + iVar18 + -1;
            uVar47 = size;
            do {
              puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
              puVar6 = puVar6 + 1;
              uVar1 = *puVar6;
              *puVar6 = *puVar10;
              *puVar10 = uVar1;
              uVar47 = uVar47 - 1;
            } while (uVar47 != 0);
            cVar8 = (*compare)(paVar34,paVar31,arg);
            if (cVar8 < 0) {
              uVar5 = uVar30 + 2;
              goto LAB_0003a660;
            }
            cVar8 = (*compare)(paVar35,paVar36,arg);
            if (cVar8 < 0) {
              uVar5 = uVar30 + 2;
              goto LAB_0003a6c4;
            }
          }
          else {
            cVar8 = (*compare)(paVar34,paVar31,arg);
            if (cVar8 < 0) {
              uVar5 = uVar30 + 2;
            }
LAB_0003a60c:
            cVar8 = (*compare)(paVar35,paVar36,arg);
            uVar5 = uVar5 - (cVar8 >> 0x1f);
          }
        }
        else {
          cVar8 = (*compare)(paVar34,paVar31,arg);
          if (-1 < cVar8) goto LAB_0003a4f4;
          uVar5 = uVar30 + 1;
          if ((bool)(bVar46 >> 1 & 1)) goto LAB_0003a60c;
LAB_0003a660:
          puVar6 = base + iVar18 + -1;
          puVar10 = base + iVar21 + -1;
          uVar47 = size;
          do {
            puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar10;
            *puVar10 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
          cVar8 = (*compare)(paVar35,paVar36,arg);
          if (-1 < cVar8) goto LAB_0003a6e4;
          uVar5 = uVar5 + 1;
LAB_0003a6c4:
          puVar6 = paVar35 + -1;
          puVar10 = paVar36 + -1;
          uVar47 = size;
          do {
            puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar10;
            *puVar10 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
        }
      }
LAB_0003a6e4:
      uVar28 = uVar25 & 0xffffffff;
      cVar8 = (*compare)(base + iVar18,paVar35,arg);
      if (cVar8 < 0) {
        uVar5 = uVar5 + 1;
        if ((bool)(bVar46 >> 1 & 1)) {
          cVar8 = (*compare)(paVar35,paVar36,arg);
          if (cVar8 < 0) goto LAB_0003a7dc;
        }
        else {
          puVar10 = paVar35 + -1;
          puVar6 = base + iVar18 + -1;
          uVar47 = size;
          do {
            puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar10;
            *puVar10 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
          cVar8 = (*compare)(paVar35,paVar36,arg);
          if (cVar8 < 0) goto LAB_0003a76c;
        }
LAB_0003a7bc:
        if ((uVar5 == 0) && ((bVar32 & bVar24 & 1) != 0)) {
LAB_0003af94:
          bVar45 = partialInsertionSort__func_73(uStack_31c,uVar23,&cStack_310);
          if (bVar45) goto LAB_0003b1c8;
        }
      }
      else {
        cVar8 = (*compare)(paVar35,paVar36,arg);
        if (-1 < cVar8) goto LAB_0003a7bc;
        if (!(bool)(bVar46 >> 1 & 1)) {
LAB_0003a76c:
          puVar6 = paVar35 + -1;
          puVar10 = paVar36 + -1;
          uVar47 = size;
          do {
            puVar10 = puVar10 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar6 = puVar6 + 1;
            uVar1 = *puVar6;
            *puVar6 = *puVar10;
            *puVar10 = uVar1;
            uVar47 = uVar47 - 1;
          } while (uVar47 != 0);
          if (uVar5 != 0xb) goto LAB_0003a850;
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: usize j@[???] */
          uVar43 = (uVar37 & 0xffffffff) - 1;
LAB_0003a7f0:
          iStack_314 = (int)uVar43;
          iVar26 = size * iStack_314;
          iVar18 = size * uStack_31c;
          paVar34 = base;
          uVar47 = size;
          uVar16 = uVar28;
          do {
            do {
                    /* Unresolved local var: u8 tmp@[???] */
              uVar1 = paVar34[iVar18];
              paVar34[iVar18] = paVar34[iVar26];
              paVar34[iVar26] = uVar1;
              uVar47 = uVar47 - 1;
              paVar34 = paVar34 + 1;
            } while (uVar47 != 0);
            uVar16 = uVar16 + 1;
            uVar43 = uVar43 - 1;
            iVar26 = iVar26 - size;
            iVar18 = iVar18 + size;
            paVar34 = base;
            uVar47 = size;
          } while ((uVar16 & 0xffffffff) < (uVar43 & 0xffffffff));
LAB_0003a838:
          iStack_314 = iStack_314 - uVar7;
          if ((bVar32 & bVar24 & 1) == 0) goto LAB_0003a850;
          goto LAB_0003af94;
        }
LAB_0003a7dc:
        if (uVar5 == 0xb) {
          uVar43 = (uVar37 & 0xffffffff) - 1;
          iStack_314 = (int)uVar43;
          if (!(bool)(bVar46 >> 1 & 1)) goto LAB_0003a7f0;
          goto LAB_0003a838;
        }
      }
LAB_0003a850:
      uVar43 = uVar37 & 0xffffffff;
      iStack_314 = iStack_314 * size;
      if ((uVar28 == 0) ||
         (cVar8 = (*compare)(base + (int)(uVar28 - 1) * size,base + iStack_314,arg), cVar8 < 0)) {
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
        iVar26 = uStack_31c * size;
        paVar34 = base;
        uVar47 = size;
        if (!(bool)(bVar46 >> 1 & 1)) {
          do {
                    /* Unresolved local var: u8 tmp@[???] */
            uVar1 = paVar34[iVar26];
            paVar34[iVar26] = paVar34[iStack_314];
            paVar34[iStack_314] = uVar1;
            uVar47 = uVar47 - 1;
            paVar34 = paVar34 + 1;
          } while (uVar47 != 0);
        }
        paVar35 = base + iVar26;
        uVar16 = uVar43 - 1;
        uVar27 = uVar43 - uVar28;
        paVar36 = base + size * (uStack_31c + 1);
        lVar4 = 0;
        uVar28 = uVar28 - 1;
        paVar34 = paVar35;
        do {
          uVar41 = uVar28;
          lVar2 = lVar4;
          uVar27 = uVar27 - 1;
          if ((uVar27 & 0xffffffff) == 0) goto LAB_0003aaf0;
          cVar8 = (*compare)(paVar36,paVar35,arg);
          uVar28 = uVar41 + 1;
          paVar34 = paVar34 + size;
          paVar36 = paVar36 + size;
          lVar4 = lVar2 + 1;
        } while (cVar8 < 0);
        if ((uVar28 & 0xffffffff) < (uVar16 & 0xffffffff)) {
          paVar36 = base + size * (int)uVar16;
          uVar43 = (~(uVar25 & 0xffffffff) + uVar43) - lVar2;
          do {
            cVar8 = (*compare)(paVar36,paVar35,arg);
            if (cVar8 < 0) break;
            uVar43 = uVar43 - 1;
            uVar16 = uVar16 - 1;
            paVar36 = paVar36 + iVar20;
          } while ((uVar43 & 0xffffffff) != 0);
        }
        if ((uVar28 & 0xffffffff) < (uVar16 & 0xffffffff)) {
          if (!(bool)(bVar46 >> 1 & 1)) {
            iVar18 = (int)uVar16 * size;
            iVar39 = 0;
            uVar47 = size;
            do {
                    /* Unresolved local var: u8 * bb@[DW_OP_breg3(r3): 0; DW_OP_breg4(r4): 0;
                       DW_OP_plus; DW_OP_stack_value]
                       Unresolved local var: u8 tmp@[???] */
              uVar1 = paVar34[iVar39];
              paVar34[iVar39] = base[iVar39 + iVar18];
              base[iVar39 + iVar18] = uVar1;
              iVar39 = iVar39 + 1;
              uVar47 = uVar47 - 1;
            } while (uVar47 != 0);
          }
          uVar41 = uVar41 + 3;
          uVar16 = uVar16 - 1;
          if ((uVar16 & 0xffffffff) < (uVar41 & 0xffffffff)) {
LAB_0003aae0:
            if (!(bool)(bVar46 >> 1 & 1)) {
              iVar9 = (int)uVar16;
LAB_0003b01c:
              paVar34 = base;
              uVar47 = size;
              do {
                    /* Unresolved local var: u8 tmp@[???] */
                uVar1 = paVar34[iVar9 * size];
                paVar34[iVar9 * size] = paVar34[iVar26];
                paVar34[iVar26] = uVar1;
                paVar34 = paVar34 + 1;
                uVar47 = uVar47 - 1;
              } while (uVar47 != 0);
            }
          }
          else {
            uVar28 = 0;
            uVar27 = 0;
            uVar33 = 0;
            uVar17 = 0;
            uVar29 = uVar16;
            uVar43 = uVar41;
            do {
                    /* Unresolved local var: usize num_unknown@[???]
                       Unresolved local var: u7 left_split@[???]
                       Unresolved local var: u7 right_split@[???]
                       Unresolved local var: u32 num@[???] */
              bVar45 = (uVar27 & 0xffffffff) == 0;
              uVar38 = (uVar16 - uVar43) + 1;
              iVar18 = (int)uVar17;
              uVar42 = uVar33;
              if ((uVar28 & 0xffffffff) == 0) {
                uVar28 = (ulonglong)((uint)uVar38 >> ((int)uVar27 == 0));
                if (uVar28 < 0x40) {
                  uVar38 = uVar38 - uVar28;
                  uVar13 = uVar28;
                }
                else {
                  uVar13 = 0x40;
                  uVar38 = (uVar16 - uVar43) - 0x3f;
                }
                if (0x3f < (uVar38 & 0xffffffff)) {
                  uVar38 = 0x40;
                }
                if (!bVar45) {
                  uVar38 = 0;
                }
                if (uVar28 != 0) {
                  paVar34 = base + size * (int)uVar43;
                  uVar28 = 0;
                  bVar24 = 0;
                  uVar42 = uVar13;
                  do {
                    /* Unresolved local var: usize k@[???] */
                    abStack_101[(int)uVar28 + 1] = bVar24;
                    uVar7 = (*compare)(paVar34,paVar35,arg);
                    uVar42 = uVar42 - 1;
                    bVar24 = bVar24 + 1;
                    uVar28 = uVar28 + ((~(ulonglong)uVar7 & 0xffffffff) >> 0x1f);
                    paVar34 = paVar34 + size;
                  } while ((uVar42 & 0xffffffff) != 0);
                  uVar43 = uVar13 + (uVar43 & 0xffffffff);
                  uVar42 = uVar33 & 0xffffffff;
                  goto joined_r0x0003aef0;
                }
                uVar28 = 0;
                if ((uVar38 & 0xffffffff) != 0) goto LAB_0003ac70;
LAB_0003aef4:
                uVar38 = 0;
                uVar13 = uVar28;
                uVar33 = uVar42;
                if ((uVar27 & 0xffffffff) <= (uVar28 & 0xffffffff)) {
LAB_0003ad1c:
                  uVar13 = uVar27;
                  uVar33 = uVar42;
                }
              }
              else {
                if (0x3f < (uVar38 & 0xffffffff)) {
                  uVar38 = 0x40;
                }
                if (bVar45) {
joined_r0x0003aef0:
                  if ((uVar38 & 0xffffffff) == 0) goto LAB_0003aef4;
LAB_0003ac70:
                  paVar34 = base + size * (int)uVar16;
                  bVar24 = 0;
                  uVar42 = uVar38;
                  do {
                    /* Unresolved local var: usize k@[???] */
                    abStack_c1[(int)uVar27 + 1] = bVar24;
                    uVar7 = (*compare)(paVar34,paVar35,arg);
                    uVar42 = uVar42 - 1;
                    bVar24 = bVar24 + 1;
                    uVar27 = (uVar7 >> 0x1f) + uVar27;
                    paVar34 = paVar34 + iVar20;
                  } while ((uVar42 & 0xffffffff) != 0);
                  uVar16 = uVar16 & 0xffffffff;
                  uVar43 = uVar43 & 0xffffffff;
                  uVar42 = uVar33 & 0xffffffff;
                  uVar13 = uVar28;
                  uVar33 = uVar33 & 0xffffffff;
                  if ((uVar27 & 0xffffffff) <= (uVar28 & 0xffffffff)) goto LAB_0003ad1c;
                }
                else {
                  uVar38 = 0;
                  uVar13 = uVar28;
                  if ((uVar27 & 0xffffffff) <= (uVar28 & 0xffffffff)) goto LAB_0003ad1c;
                }
              }
              if (((uVar13 & 0xffffffff) != 0) && (!(bool)(bVar46 >> 1 & 1))) {
                uVar42 = 0;
                do {
                    /* Unresolved local var: usize m@[DW_OP_reg7(r7)] */
                  iVar39 = ((int)uVar41 + (uint)abStack_101[(int)uVar42 + (int)uVar33 + 1]) * size;
                  iVar21 = ((int)uVar29 - (uint)abStack_c1[(int)uVar42 + iVar18 + 1]) * size;
                  paVar34 = base;
                  uVar47 = size;
                  do {
                    /* Unresolved local var: u8 tmp@[???] */
                    uVar1 = paVar34[iVar39];
                    paVar34[iVar39] = paVar34[iVar21];
                    paVar34[iVar21] = uVar1;
                    paVar34 = paVar34 + 1;
                    uVar47 = uVar47 - 1;
                  } while (uVar47 != 0);
                  uVar42 = uVar42 + 1;
                } while ((uVar42 & 0xffffffff) != (uVar13 & 0xffffffff));
              }
              uVar3 = uVar17 & 0xffffffff;
              uVar28 = uVar28 - uVar13;
              uVar42 = uVar13 + uVar33;
              uVar17 = 0;
              uVar33 = uVar42;
              if (uVar28 == 0) {
                uVar33 = 0;
                uVar41 = uVar43;
              }
              uVar27 = uVar27 - uVar13;
              bVar45 = uVar27 == 0;
              if (!bVar45) {
                uVar17 = uVar13 + uVar3;
              }
              uVar3 = uVar16 - uVar38;
              if (!bVar45) {
                uVar3 = uVar29;
              }
              uVar16 = uVar16 - uVar38;
              uVar29 = uVar3;
            } while ((uVar43 & 0xffffffff) <= (uVar16 & 0xffffffff));
            if (uVar28 != 0) {
              if ((bool)(bVar46 >> 1 & 1)) {
                uVar16 = uVar16 - uVar28;
                uVar43 = uVar16 + 1;
              }
              else {
                iVar39 = size * (int)uVar16;
                do {
                  uVar43 = uVar16;
                  iVar21 = (int)uVar28;
                  uVar28 = uVar28 - 1;
                  iVar21 = ((int)uVar41 + (uint)abStack_101[iVar21 + (int)uVar42]) * size;
                  paVar34 = base;
                  uVar47 = size;
                  do {
                    /* Unresolved local var: u8 tmp@[???] */
                    uVar1 = paVar34[iVar21];
                    paVar34[iVar21] = paVar34[iVar39];
                    paVar34[iVar39] = uVar1;
                    paVar34 = paVar34 + 1;
                    uVar47 = uVar47 - 1;
                  } while (uVar47 != 0);
                  uVar16 = uVar43 - 1;
                  iVar39 = iVar39 - size;
                } while ((uVar28 & 0xffffffff) != 0);
              }
            }
            if (bVar45) goto LAB_0003aae0;
            if (!(bool)(bVar46 >> 1 & 1)) {
              iVar39 = size * (int)uVar43;
              do {
                uVar16 = uVar43;
                iVar21 = (int)uVar27;
                iVar9 = (int)uVar16;
                uVar27 = uVar27 - 1;
                iVar21 = ((int)uVar3 - (uint)abStack_c1[iVar21 + (int)uVar13 + iVar18]) * size;
                paVar34 = base;
                uVar47 = size;
                do {
                    /* Unresolved local var: u8 tmp@[???] */
                  uVar1 = paVar34[iVar21];
                  paVar34[iVar21] = paVar34[iVar39];
                  paVar34[iVar39] = uVar1;
                  paVar34 = paVar34 + 1;
                  uVar47 = uVar47 - 1;
                } while (uVar47 != 0);
                iVar39 = iVar39 + size;
                uVar43 = uVar16 + 1;
              } while ((uVar27 & 0xffffffff) != 0);
              goto LAB_0003b01c;
            }
            uVar16 = (uVar27 + uVar43) - 1;
          }
          bVar24 = 0;
        }
        else {
LAB_0003aaf0:
          bVar24 = 1;
          if (!(bool)(bVar46 >> 1 & 1)) {
            iVar18 = (int)uVar16 * size;
            paVar34 = base;
            uVar47 = size;
            do {
                    /* Unresolved local var: u8 tmp@[???] */
              uVar1 = paVar34[iVar18];
              paVar34[iVar18] = paVar34[iVar26];
              paVar34[iVar26] = uVar1;
              paVar34 = paVar34 + 1;
              uVar47 = uVar47 - 1;
            } while (uVar47 != 0);
          }
        }
        uVar43 = uVar37 & 0xffffffff;
        uVar25 = uVar25 & 0xffffffff;
        uVar37 = uVar16 + 1;
        bVar45 = (uVar16 - uVar25 & 0xffffffff) < (uVar43 - uVar37 & 0xffffffff);
        bVar32 = 1;
        bVar14 = 1;
        if (bVar45) {
          bVar14 = 0;
          if (!bVar45) goto LAB_0003b0b0;
LAB_0003b06c:
          bVar15 = 1;
          if (bVar45) goto LAB_0003b0b8;
LAB_0003b070:
          if ((uVar43 - uVar37 & 0xffffffff) < (uVar40 & 0xffffffff) >> 3) goto LAB_0003b0c8;
LAB_0003b084:
          bVar19 = 1;
          if (bVar45) goto LAB_0003b0d4;
LAB_0003b08c:
          uVar28 = uVar37;
          if (!bVar45) goto LAB_0003b0d8;
LAB_0003b094:
          uVar25 = uVar37;
          if (bVar45) goto LAB_0003b0e4;
LAB_0003b09c:
          uVar11 = (undefined4)uVar25;
        }
        else {
          if (bVar45) goto LAB_0003b06c;
LAB_0003b0b0:
          bVar15 = 0;
          if (!bVar45) goto LAB_0003b070;
LAB_0003b0b8:
          if ((uVar40 & 0xffffffff) >> 3 <= (uVar16 - uVar25 & 0xffffffff)) goto LAB_0003b084;
LAB_0003b0c8:
          bVar19 = 0;
          if (!bVar45) goto LAB_0003b08c;
LAB_0003b0d4:
          uVar28 = uVar25;
          if (bVar45) goto LAB_0003b094;
LAB_0003b0d8:
          if (!bVar45) goto LAB_0003b09c;
LAB_0003b0e4:
          uVar11 = (undefined4)uVar25;
          uVar43 = uVar16;
        }
        if (!bVar45) {
          uVar23 = (usize)uVar16;
        }
        iVar26 = iVar22 * 0x10;
        iVar22 = iVar22 + 1;
        *(undefined4 *)(abStack_2f4 + iVar26 + -0xc) = uVar11;
        *(uint *)(abStack_2f4 + iVar26 + -4) = uStack_32c;
        abStack_2f4[iVar26] = bVar14 & bVar12;
        bVar12 = bVar15 & bVar12;
        *(usize *)(abStack_2f4 + iVar26 + -8) = uVar23;
        abStack_2f4[iVar26 + 1] = bVar19;
        abStack_2f4[iVar26 + 2] = bVar24;
      }
      else {
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: usize j@[???] */
        iVar26 = uStack_31c * size;
        paVar36 = base + iVar26;
        paVar34 = base;
        uVar23 = size;
        if ((bool)(bVar46 >> 1 & 1)) {
          uVar16 = uVar43 - 1;
          uVar25 = uVar28;
          uVar40 = uVar28;
          uVar37 = uVar43;
          if ((uVar16 & 0xffffffff) < uVar28) goto LAB_0003ab40;
          do {
            uVar25 = uVar28;
            uVar40 = uVar16;
LAB_0003ab40:
            do {
              uVar27 = (uVar40 - uVar25) + 1;
              lVar4 = 0;
              uVar28 = uVar25;
              do {
                uVar41 = uVar28;
                lVar2 = lVar4;
                uVar27 = uVar27 - 1;
                if ((uVar27 & 0xffffffff) == 0) {
                  uVar28 = uVar40 + 1;
                  goto LAB_0003a130;
                }
                uVar28 = uVar41 + 1;
                cVar8 = (*compare)(paVar36,base,arg);
                lVar4 = lVar2 + 1;
              } while (-1 < cVar8);
              if ((uVar16 & 0xffffffff) <= (uVar41 & 0xffffffff)) goto LAB_0003a130;
              uVar25 = (~uVar25 + uVar37) - lVar2;
              uVar37 = uVar16;
              while (cVar8 = (*compare)(paVar36,base,arg), cVar8 < 0) {
                uVar25 = uVar25 - 1;
                uVar37 = uVar37 - 1;
                if ((uVar25 & 0xffffffff) == 0) goto LAB_0003a130;
              }
              uVar16 = uVar37 - 1;
              uVar25 = uVar28;
              uVar40 = uVar28;
            } while ((uVar16 & 0xffffffff) < (uVar28 & 0xffffffff));
          } while( true );
        }
        do {
                    /* Unresolved local var: u8 tmp@[???] */
          uVar1 = paVar34[iVar26];
          paVar34[iVar26] = paVar34[iStack_314];
          paVar34[iStack_314] = uVar1;
          uVar23 = uVar23 - 1;
          paVar34 = paVar34 + 1;
        } while (uVar23 != 0);
        uVar25 = uVar43;
        while( true ) {
          uVar40 = uVar25 - 1;
          lVar4 = 0;
          if (uStack_31c <= uVar40) {
            lVar4 = uVar40 - uStack_31c;
          }
          uVar37 = lVar4 + 1;
          paVar34 = base + size * uStack_31c;
          paVar35 = base + size * (uStack_31c + 1);
          lVar4 = 0;
          uVar28 = (ulonglong)uStack_31c;
          do {
            uVar16 = uVar28;
            lVar2 = lVar4;
            uVar37 = uVar37 - 1;
            uVar28 = uVar16 + 1;
            if ((uVar37 & 0xffffffff) == 0) goto LAB_0003a130;
            cVar8 = (*compare)(paVar36,paVar35,arg);
            paVar34 = paVar34 + size;
            paVar35 = paVar35 + size;
            lVar4 = lVar2 + 1;
          } while (-1 < cVar8);
          if ((uVar40 & 0xffffffff) <= (uVar16 & 0xffffffff)) break;
          paVar35 = base + size * (int)uVar40;
          uVar37 = (~(ulonglong)uStack_31c + uVar25) - lVar2;
          uVar25 = uVar40;
          while (cVar8 = (*compare)(paVar36,paVar35,arg), cVar8 < 0) {
            uVar37 = uVar37 - 1;
            uVar25 = uVar25 - 1;
            paVar35 = paVar35 + iVar20;
            if ((uVar37 & 0xffffffff) == 0) goto LAB_0003a130;
          }
          iVar26 = 0;
          uVar23 = size;
          do {
                    /* Unresolved local var: u8 tmp@[???] */
            uVar1 = paVar34[iVar26];
            paVar34[iVar26] = paVar35[iVar26];
            paVar35[iVar26] = uVar1;
            iVar26 = iVar26 + 1;
            uVar23 = uVar23 - 1;
          } while (uVar23 != 0);
          uStack_31c = (uint)uVar28;
        }
      }
LAB_0003a130:
      uVar37 = uVar43;
      uVar25 = uVar28;
      uVar40 = uVar43 - uVar28;
    }
    if ((bVar12 & 1) == 0) {
                    /* Unresolved local var: usize i@[???] */
      uVar40 = uVar25 + 1;
      if ((uVar40 & 0xffffffff) < (uVar37 & 0xffffffff)) {
        if ((bool)(bVar46 >> 1 & 1)) {
          do {
            do {
              cVar8 = (*compare)(base,base,arg);
            } while (cVar8 < 0);
            uVar40 = uVar40 + 1;
          } while ((uVar40 & 0xffffffff) != (uVar37 & 0xffffffff));
        }
        else {
                    /* Unresolved local var: usize j@[???] */
          iVar18 = size * uStack_31c;
          iVar26 = size * (int)uVar40;
          do {
            iVar9 = (*compare)(base + (int)uVar40 * size,base + (int)uVar25 * size,arg);
            iVar39 = iVar26;
            iVar21 = iVar18;
            while( true ) {
              uVar23 = size;
              paVar34 = base;
              if (-1 < iVar9) break;
              do {
                    /* Unresolved local var: u8 tmp@[???] */
                uVar1 = paVar34[iVar39];
                paVar34[iVar39] = paVar34[iVar21];
                paVar34[iVar21] = uVar1;
                uVar23 = uVar23 - 1;
                paVar34 = paVar34 + 1;
              } while (uVar23 != 0);
              iVar9 = (int)uVar25;
              uVar25 = uVar25 - 1;
              iVar9 = (*compare)(base + iVar9 * size,base + (int)uVar25 * size,arg);
              iVar21 = iVar21 - size;
              iVar39 = iVar39 - size;
            }
            uVar28 = uVar40 + 1;
            iVar18 = iVar18 + size;
            iVar26 = iVar26 + size;
            uVar25 = uVar40;
            uVar40 = uVar28;
          } while ((uVar28 & 0xffffffff) != (uVar37 & 0xffffffff));
        }
      }
    }
    else {
                    /* Unresolved local var: usize i@[???] */
      uVar40 = uVar25 + 1;
      if ((uVar40 & 0xffffffff) < (uVar37 & 0xffffffff)) {
        if ((bool)(bVar46 >> 1 & 1)) {
          uVar28 = uVar25;
          do {
            uVar43 = uVar28;
            if ((uVar25 & 0xffffffff) < (uVar40 & 0xffffffff)) {
              do {
                cVar8 = (*compare)(base,base,arg);
                if (-1 < cVar8) break;
                uVar16 = uVar43 & 0xffffffff;
                uVar43 = uVar43 - 1;
              } while ((uVar25 & 0xffffffff) < uVar16);
            }
            uVar40 = uVar40 + 1;
            uVar28 = uVar28 + 1;
          } while ((uVar40 & 0xffffffff) != (uVar37 & 0xffffffff));
        }
        else {
                    /* Unresolved local var: usize j@[???] */
          paVar36 = base + size * uStack_31c;
          paVar34 = base + size * (int)uVar40;
          do {
            if ((uVar25 & 0xffffffff) < (uVar40 & 0xffffffff)) {
              uVar28 = uVar40;
              paVar35 = paVar34;
              paVar31 = paVar36;
              do {
                iVar26 = (int)uVar28;
                uVar28 = uVar28 - 1;
                cVar8 = (*compare)(base + iVar26 * size,base + (int)uVar28 * size,arg);
                if (-1 < cVar8) break;
                iVar26 = 0;
                uVar23 = size;
                do {
                    /* Unresolved local var: u8 tmp@[???] */
                  uVar1 = paVar35[iVar26];
                  paVar35[iVar26] = paVar31[iVar26];
                  paVar31[iVar26] = uVar1;
                  iVar26 = iVar26 + 1;
                  uVar23 = uVar23 - 1;
                } while (uVar23 != 0);
                paVar31 = paVar31 + iVar20;
                paVar35 = paVar35 + iVar20;
              } while ((uVar25 & 0xffffffff) < (uVar28 & 0xffffffff));
            }
            uVar40 = uVar40 + 1;
            paVar36 = paVar36 + size;
            paVar34 = paVar34 + size;
          } while ((uVar40 & 0xffffffff) != (uVar37 & 0xffffffff));
        }
      }
    }
LAB_0003b1c8:
                    /* Unresolved local var: struct_{_usize,_u1_} ov@[???] */
    bVar45 = iVar22 == 0;
    iVar22 = iVar22 + -1;
    if (bVar45) {
      return;
    }
    iVar26 = iVar22 * 0x10;
    uVar25 = (ulonglong)*(uint *)(abStack_2f4 + iVar26 + -0xc);
    uStack_32c = *(uint *)(abStack_2f4 + iVar26 + -4);
    n = *(usize *)(abStack_2f4 + iVar26 + -8);
    bVar24 = abStack_2f4[iVar26 + 2];
    bVar32 = abStack_2f4[iVar26 + 1];
    bVar12 = abStack_2f4[iVar26];
  } while( true );
}

