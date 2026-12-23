
int FUN_140029c70(longlong param_1,longlong param_2,char *param_3,undefined *param_4,
                 undefined8 param_5,uint param_6,uint param_7,undefined8 param_8,undefined4 *param_9
                 ,undefined4 *param_10)

{
  short *psVar1;
  int iVar2;
  uint uVar3;
  int *piVar4;
  bool bVar5;
  undefined1 *puVar6;
  int iVar7;
  int iVar8;
  ulonglong uVar9;
  undefined8 uVar10;
  undefined1 (*pauVar11) [16];
  undefined8 *puVar12;
  ulonglong uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  undefined1 (*pauVar17) [16];
  undefined8 *puVar18;
  longlong *plVar19;
  uint uVar20;
  ulonglong uVar21;
  longlong lVar22;
  longlong lVar23;
  int iVar24;
  int *piVar25;
  ushort *puVar26;
  uint uVar27;
  ulonglong uVar28;
  undefined8 *puVar29;
  undefined4 uVar30;
  bool bVar31;
  short sVar32;
  short sVar35;
  short sVar36;
  short sVar37;
  short sVar38;
  short sVar39;
  short sVar40;
  short sVar41;
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  longlong local_228 [27];
  longlong local_150;
  uint local_148;
  longlong *local_140;
  undefined1 *local_138;
  longlong local_130;
  undefined1 *local_128;
  ulonglong local_120;
  ulonglong local_118;
  uint local_10c;
  ulonglong local_108;
  longlong *local_100;
  ulonglong local_f8;
  ulonglong local_f0;
  longlong local_e8;
  int local_dc;
  uint local_d8;
  uint local_d4;
  undefined8 local_d0;
  undefined1 (*local_c8) [16];
  longlong local_c0;
  code *local_b8;
  uint local_b0;
  uint local_ac;
  
  local_dc = 0;
  if (*(char *)(param_1 + 0x42) != '\0') {
    return 8;
  }
  uVar21 = (ulonglong)param_3 & 0xffffffff;
  uVar27 = (uint)param_3;
  piVar25 = (int *)param_4;
  local_130 = param_2;
  if (*(char *)(param_1 + 0x3f) == '\0') {
    param_3 = (char *)0x1;
    piVar25 = (int *)0xa;
    iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),1);
    uVar16 = uVar27;
    if (iVar7 != 0) goto joined_r0x000140029dcb;
  }
  *(undefined1 *)(param_1 + 0x41) = 1;
  if (uVar27 != 0) {
    do {
      if (*(char *)(param_1 + 0x3f) != '\0') {
LAB_140029d75:
        *(undefined1 *)(param_1 + 0x40) = 1;
        goto LAB_140029d85;
      }
      param_3 = (char *)0x1;
      piVar25 = (int *)0xa;
      iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),0);
      if ((param_4 == (undefined *)0x0) || (iVar7 != 5)) {
        if (iVar7 != 5) {
          if (iVar7 == 0) goto LAB_140029d75;
          goto LAB_140029db8;
        }
        break;
      }
      iVar7 = (*(code *)param_4)(param_5);
    } while (iVar7 != 0);
    param_4 = (code *)0x0;
  }
  uVar21 = 0;
LAB_140029d85:
  uVar9 = FUN_140024db0(param_1,&local_dc);
  iVar7 = (int)uVar9;
  if (local_dc != 0) {
    piVar4 = (int *)**(undefined8 **)(param_1 + 8);
    if (2 < *piVar4) {
      param_3 = (char *)0x0;
      (**(code **)(piVar4 + 0x24))(*(undefined8 **)(param_1 + 8),0);
    }
  }
LAB_140029db8:
  uVar16 = (uint)uVar21;
  if (iVar7 != 0) goto joined_r0x000140029dcb;
  uVar20 = *(uint *)(param_1 + 0x58);
  uVar14 = CONCAT22(*(undefined2 *)(param_1 + 0x56),*(undefined2 *)(param_1 + 0x56)) & 0x1fe00;
  local_b0 = uVar27;
  if ((uVar20 != 0) && (uVar14 != param_7)) {
    iVar7 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0xfb26);
    uVar27 = local_b0;
    goto joined_r0x000140029dcb;
  }
  lVar23 = **(longlong **)(param_1 + 0x30);
  local_c0 = lVar23;
  if (*(uint *)(lVar23 + 0x60) < uVar20) {
    local_120 = (ulonglong)*(uint *)(param_1 + 0x5c);
    iVar7 = 0;
    lVar22 = 1;
    local_d8 = uVar14;
    local_ac = uVar16;
    do {
      uVar27 = *(uint *)(lVar23 + 100 + lVar22 * 4);
      if (uVar27 < uVar20) {
        do {
          if (*(char *)(param_1 + 0x3f) != '\0') {
LAB_14002a004:
            uVar27 = 0xffffffff;
            if (lVar22 == 1) {
              uVar27 = uVar20;
            }
            *(uint *)(local_c0 + 100 + lVar22 * 4) = uVar27;
            iVar7 = 0;
            if (*(char *)(param_1 + 0x3f) == '\0') {
              param_3 = (char *)0x1;
              piVar25 = (int *)0x9;
              (**(code **)(**(longlong **)(param_1 + 8) + 0x70))
                        (*(longlong **)(param_1 + 8),(int)lVar22 + 3);
            }
            goto LAB_140029f88;
          }
          param_3 = (char *)0x1;
          piVar25 = (int *)0xa;
          iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))();
          if (((code *)param_4 == (code *)0x0) || (iVar7 != 5)) {
            if (iVar7 == 5) goto LAB_14002a033;
            if (iVar7 == 0) goto LAB_14002a004;
            uVar27 = local_b0;
            uVar16 = local_ac;
            goto LAB_14002a259;
          }
          iVar7 = (*(code *)param_4)(param_5);
        } while (iVar7 != 0);
        iVar7 = 5;
LAB_14002a033:
        param_4 = (code *)0x0;
        uVar20 = uVar27;
LAB_140029f88:
        uVar21 = (ulonglong)local_ac;
        lVar23 = local_c0;
      }
      uVar16 = (uint)uVar21;
      lVar22 = lVar22 + 1;
    } while (lVar22 != 5);
    if (uVar20 <= *(uint *)(lVar23 + 0x60)) {
      pauVar11 = (undefined1 (*) [16])0x0;
      goto LAB_14002a130;
    }
    iVar8 = *(int *)(lVar23 + 0x60);
    uVar14 = *(uint *)(param_1 + 0x58);
    local_b8 = (code *)param_4;
    uVar10 = FUN_1400020d0(lVar23,param_4,(longlong *)param_3,(longlong)piVar25);
    iVar7 = 7;
    uVar27 = local_b0;
    if ((int)uVar10 != 0) goto joined_r0x000140029dcb;
    uVar21 = (ulonglong)(uVar14 + 0x1000) + 0xffffffff021 >> 0xc;
    local_d0 = (longlong *)(uVar21 << 0x20);
    param_3 = (char *)(((longlong)local_d0 >> 0x1b) + (ulonglong)uVar14 * 2 + 0x28);
    local_d4 = uVar20;
    pauVar11 = (undefined1 (*) [16])FUN_140002c10((longlong)param_3);
    uVar27 = local_b0;
    uVar16 = local_ac;
    if (pauVar11 == (undefined1 (*) [16])0x0) goto joined_r0x000140029dcb;
    iVar15 = (int)uVar21;
    uVar10 = 0;
    pauVar17 = pauVar11;
    local_118 = (ulonglong)uVar14;
    local_e8 = param_1;
    FUN_1400d1de0(pauVar11,0,(ulonglong)param_3);
    *(int *)(*pauVar11 + 4) = iVar15 + 1;
    local_c8 = pauVar11;
    uVar10 = FUN_1400020d0(pauVar17,uVar10,(longlong *)param_3,(longlong)piVar25);
    if ((int)uVar10 == 0) {
      uVar27 = 0x1000;
      if ((uint)local_118 < 0x1000) {
        uVar27 = (uint)local_118;
      }
      puVar12 = (undefined8 *)FUN_140002c10((ulonglong)(uVar27 * 2));
    }
    else {
      puVar12 = (undefined8 *)0x0;
    }
    bVar31 = puVar12 != (undefined8 *)0x0;
    iVar7 = 7;
    param_1 = local_e8;
    pauVar11 = local_c8;
    uVar16 = local_ac;
    if (bVar31) {
      iVar7 = 0;
      iVar8 = (int)((ulonglong)(iVar8 + 0x1001) + 0xffffffff021 >> 0xc);
      if (iVar8 <= iVar15) {
        local_128 = *local_c8 + 8;
        param_3 = (char *)(longlong)iVar8;
        local_d0 = (longlong *)((longlong)local_d0 >> 0x20);
        local_138 = local_c8[1] + 8;
        do {
          uVar16 = local_ac;
          pauVar11 = local_c8;
          param_1 = local_e8;
          if (((longlong)*(int *)(local_e8 + 0x28) <= (longlong)param_3) ||
             (lVar23 = *(longlong *)(*(longlong *)(local_e8 + 0x30) + (longlong)param_3 * 8),
             lVar23 == 0)) {
            uVar21 = FUN_140025900(local_e8,(int)param_3,&local_150);
            iVar7 = (int)uVar21;
            if (local_150 == 0) {
              iVar7 = iVar7 + (uint)(iVar7 == 0);
            }
            else {
              lVar22 = 0;
              if ((longlong *)param_3 == (longlong *)0x0) {
                lVar22 = 0x88;
              }
              if (iVar7 == 0) {
                lVar23 = local_150 + lVar22;
                goto LAB_14002a455;
              }
            }
            bVar31 = false;
            goto LAB_14002a89a;
          }
          lVar22 = 0;
          if ((longlong *)param_3 == (longlong *)0x0) {
            lVar22 = 0x88;
          }
          lVar23 = lVar23 + lVar22;
LAB_14002a455:
          uVar21 = (ulonglong)((int)param_3 * 0x1000 - 0x22);
          if ((longlong *)param_3 == (longlong *)0x0) {
            uVar21 = 0;
          }
          uVar27 = (int)local_118 - (uint)uVar21;
          if ((longlong *)param_3 != local_d0) {
            uVar27 = 0x4000U - (int)lVar22 >> 2;
          }
          piVar25 = (int *)(ulonglong)uVar27;
          lVar22 = (longlong)*(int *)(*pauVar11 + 4) * 0x20;
          local_100 = (longlong *)(local_128 + uVar21 * 2 + lVar22);
          local_10c = (uint)uVar21 | 1;
          local_148 = local_10c;
          local_140 = (longlong *)param_3;
          local_f0 = CONCAT44(local_f0._4_4_,uVar27);
          if ((int)uVar27 < 1) {
            local_228[0x18] = 0;
            local_228[0x19] = 0;
            local_228[0x16] = 0;
            local_228[0x17] = 0;
            local_228[0x14] = 0;
            local_228[0x15] = 0;
            local_228[0x12] = 0;
            local_228[0x13] = 0;
            local_228[0x10] = 0;
            local_228[0x11] = 0;
            local_228[0xe] = 0;
            local_228[0xf] = 0;
            local_228[0xc] = 0;
            local_228[0xd] = 0;
            local_228[10] = 0;
            local_228[0xb] = 0;
            local_228[8] = 0;
            local_228[9] = 0;
            local_228[6] = 0;
            local_228[7] = 0;
            local_228[4] = 0;
            local_228[5] = 0;
            local_228[2] = 0;
            local_228[3] = 0;
            local_228[0] = 0;
            local_228[1] = 0;
            puVar29 = (undefined8 *)0x0;
            uVar27 = 1;
            uVar21 = 0;
LAB_14002a75e:
            uVar9 = (ulonglong)uVar27;
            do {
              puVar18 = puVar29;
              if (((uint)piVar25 >> ((uint)uVar9 & 0x1f) & 1) != 0) {
                puVar18 = (undefined8 *)local_228[uVar9 * 2 + 1];
                iVar7 = (int)local_228[uVar9 * 2];
                bVar31 = 0 < iVar7;
                iVar8 = (int)uVar21;
                bVar5 = 0 < iVar8;
                if ((0 < iVar8) || (uVar21 = 0, 0 < iVar7)) {
                  uVar21 = 0;
                  iVar24 = 0;
                  iVar15 = 0;
                  do {
                    if ((!bVar31) ||
                       ((lVar22 = (longlong)iVar24, bVar5 &&
                        (*(uint *)(lVar23 + (ulonglong)
                                            *(ushort *)((longlong)puVar29 + (longlong)iVar15 * 2) *
                                            4) <=
                         *(uint *)(lVar23 + (ulonglong)*(ushort *)((longlong)puVar18 + lVar22 * 2) *
                                            4))))) {
                      lVar22 = (longlong)iVar15;
                      iVar15 = iVar15 + 1;
                      puVar26 = (ushort *)((longlong)puVar29 + lVar22 * 2);
                    }
                    else {
                      iVar24 = iVar24 + 1;
                      puVar26 = (ushort *)((longlong)puVar18 + lVar22 * 2);
                    }
                    iVar2 = *(int *)(lVar23 + (ulonglong)*puVar26 * 4);
                    *(ushort *)((longlong)puVar12 + uVar21 * 2) = *puVar26;
                    if (iVar24 < iVar7) {
                      iVar24 = iVar24 + (uint)(*(int *)(lVar23 + (ulonglong)
                                                                 *(ushort *)
                                                                  ((longlong)puVar18 +
                                                                  (longlong)iVar24 * 2) * 4) ==
                                              iVar2);
                    }
                    bVar31 = iVar24 < iVar7;
                    uVar21 = uVar21 + 1;
                    bVar5 = iVar15 < iVar8;
                  } while ((iVar15 < iVar8) || (iVar24 < iVar7));
                }
                FUN_1400d2d90(puVar18,puVar12,(ulonglong)(uint)((int)uVar21 * 2));
                uVar21 = uVar21 & 0xffffffff;
                piVar25 = (int *)(local_f0 & 0xffffffff);
              }
              uVar30 = (undefined4)uVar21;
              uVar9 = uVar9 + 1;
              puVar29 = puVar18;
            } while ((int)uVar9 != 0xd);
          }
          else {
            if (uVar27 < 4) {
              uVar9 = 0;
LAB_14002a5b0:
              do {
                *(short *)((longlong)local_100 + uVar9 * 2) = (short)uVar9;
                uVar9 = uVar9 + 1;
              } while (uVar27 != uVar9);
            }
            else if (uVar27 < 0x10) {
              uVar21 = 0;
LAB_14002a576:
              uVar9 = (ulonglong)(uVar27 & 0x7ffffffc);
              auVar33 = pshuflw(ZEXT416((uint)uVar21),ZEXT416((uint)uVar21),0);
              auVar33 = auVar33 | ZEXT816(0x3000200010000);
              do {
                *(longlong *)((longlong)local_100 + uVar21 * 2) = auVar33._0_8_;
                uVar21 = uVar21 + 4;
                auVar34._0_2_ = auVar33._0_2_ + 4;
                auVar34._2_2_ = auVar33._2_2_ + 4;
                auVar34._4_2_ = auVar33._4_2_ + 4;
                auVar34._6_2_ = auVar33._6_2_ + 4;
                auVar34._8_2_ = auVar33._8_2_;
                auVar34._10_2_ = auVar33._10_2_;
                auVar34._12_2_ = auVar33._12_2_;
                auVar34._14_2_ = auVar33._14_2_;
                auVar33 = auVar34;
              } while (uVar9 != uVar21);
              if ((uVar27 & 0x7ffffffc) != uVar27) goto LAB_14002a5b0;
            }
            else {
              uVar9 = (ulonglong)(uVar27 & 0x7ffffff0);
              lVar22 = lVar22 + uVar21 * 2;
              uVar21 = 0;
              sVar32 = 0;
              sVar35 = 1;
              sVar36 = 2;
              sVar37 = 3;
              sVar38 = 4;
              sVar39 = 5;
              sVar40 = 6;
              sVar41 = 7;
              do {
                psVar1 = (short *)(local_138 + uVar21 + lVar22 + -0x10);
                *psVar1 = sVar32;
                psVar1[1] = sVar35;
                psVar1[2] = sVar36;
                psVar1[3] = sVar37;
                psVar1[4] = sVar38;
                psVar1[5] = sVar39;
                psVar1[6] = sVar40;
                psVar1[7] = sVar41;
                psVar1 = (short *)(local_138 + uVar21 + lVar22);
                *psVar1 = sVar32 + 8;
                psVar1[1] = sVar35 + 8;
                psVar1[2] = sVar36 + 8;
                psVar1[3] = sVar37 + 8;
                psVar1[4] = sVar38 + 8;
                psVar1[5] = sVar39 + 8;
                psVar1[6] = sVar40 + 8;
                psVar1[7] = sVar41 + 8;
                sVar32 = sVar32 + 0x10;
                sVar35 = sVar35 + 0x10;
                sVar36 = sVar36 + 0x10;
                sVar37 = sVar37 + 0x10;
                sVar38 = sVar38 + 0x10;
                sVar39 = sVar39 + 0x10;
                sVar40 = sVar40 + 0x10;
                sVar41 = sVar41 + 0x10;
                uVar21 = uVar21 + 0x20;
              } while ((uVar27 * 2 & 0xffffffe0) != uVar21);
              if ((uVar27 & 0x7ffffff0) != uVar27) {
                uVar21 = uVar9;
                if ((uVar27 & 0xc) == 0) goto LAB_14002a5b0;
                goto LAB_14002a576;
              }
            }
            local_228[0x18] = 0;
            local_228[0x19] = 0;
            local_228[0x16] = 0;
            local_228[0x17] = 0;
            local_228[0x14] = 0;
            local_228[0x15] = 0;
            local_228[0x12] = 0;
            local_228[0x13] = 0;
            local_228[0x10] = 0;
            local_228[0x11] = 0;
            local_228[0xe] = 0;
            local_228[0xf] = 0;
            local_228[0xc] = 0;
            local_228[0xd] = 0;
            local_228[10] = 0;
            local_228[0xb] = 0;
            local_228[8] = 0;
            local_228[9] = 0;
            local_228[6] = 0;
            local_228[7] = 0;
            local_228[4] = 0;
            local_228[5] = 0;
            local_228[2] = 0;
            local_228[3] = 0;
            local_228[0] = 0;
            local_228[1] = 0;
            uVar9 = 0;
            local_f8 = (ulonglong)uVar27;
            do {
              puVar29 = (undefined8 *)((longlong)local_100 + uVar9 * 2);
              if ((uVar9 & 1) == 0) {
                uVar28 = 0;
                uVar21 = 1;
              }
              else {
                uVar13 = 1;
                uVar28 = 0;
                local_108 = uVar9;
                puVar18 = puVar29;
                do {
                  puVar29 = (undefined8 *)local_228[uVar28 * 2 + 1];
                  iVar7 = (int)local_228[uVar28 * 2];
                  bVar31 = 0 < iVar7;
                  iVar8 = (int)uVar13;
                  bVar5 = 0 < iVar8;
                  if ((0 < iVar8) || (uVar21 = 0, 0 < iVar7)) {
                    uVar21 = 0;
                    iVar24 = 0;
                    iVar15 = 0;
                    do {
                      if ((!bVar31) ||
                         ((lVar22 = (longlong)iVar24, bVar5 &&
                          (*(uint *)(lVar23 + (ulonglong)
                                              *(ushort *)((longlong)puVar18 + (longlong)iVar15 * 2)
                                              * 4) <=
                           *(uint *)(lVar23 + (ulonglong)*(ushort *)((longlong)puVar29 + lVar22 * 2)
                                              * 4))))) {
                        lVar22 = (longlong)iVar15;
                        iVar15 = iVar15 + 1;
                        puVar26 = (ushort *)((longlong)puVar18 + lVar22 * 2);
                      }
                      else {
                        iVar24 = iVar24 + 1;
                        puVar26 = (ushort *)((longlong)puVar29 + lVar22 * 2);
                      }
                      iVar2 = *(int *)(lVar23 + (ulonglong)*puVar26 * 4);
                      *(ushort *)((longlong)puVar12 + uVar21 * 2) = *puVar26;
                      if (iVar24 < iVar7) {
                        iVar24 = iVar24 + (uint)(*(int *)(lVar23 + (ulonglong)
                                                                   *(ushort *)
                                                                    ((longlong)puVar29 +
                                                                    (longlong)iVar24 * 2) * 4) ==
                                                iVar2);
                      }
                      bVar31 = iVar24 < iVar7;
                      uVar21 = uVar21 + 1;
                      bVar5 = iVar15 < iVar8;
                    } while ((iVar15 < iVar8) || (iVar24 < iVar7));
                  }
                  FUN_1400d2d90(puVar29,puVar12,(ulonglong)(uint)((int)uVar21 * 2));
                  uVar27 = (int)uVar28 + 1;
                  uVar28 = (ulonglong)uVar27;
                  uVar13 = uVar21 & 0xffffffff;
                  puVar18 = puVar29;
                  uVar9 = local_108;
                } while (((uint)local_108 >> (uVar27 & 0x1f) & 1) != 0);
              }
              local_228[uVar28 * 2 + 1] = (longlong)puVar29;
              uVar30 = (undefined4)uVar21;
              *(undefined4 *)(local_228 + uVar28 * 2) = uVar30;
              uVar9 = uVar9 + 1;
            } while (uVar9 != local_f8);
            uVar27 = (int)uVar28 + 1;
            piVar25 = (int *)(local_f0 & 0xffffffff);
            if (uVar27 < 0xd) goto LAB_14002a75e;
          }
          *(uint *)(local_128 + ((longlong)local_140 * 8 + 7) * 4) = local_10c;
          *(undefined4 *)(local_128 + ((longlong)local_140 * 8 + 6) * 4) = uVar30;
          *(longlong **)(local_128 + ((longlong)local_140 * 8 + 2) * 4) = local_100;
          *(longlong *)(local_128 + ((longlong)local_140 * 8 + 4) * 4) = lVar23;
          param_3 = (char *)((longlong)local_140 + 1);
        } while ((longlong)local_140 < (longlong)local_d0);
        bVar31 = true;
        iVar7 = 0;
        pauVar11 = local_c8;
        param_3 = (char *)local_100;
        param_1 = local_e8;
        uVar16 = local_ac;
LAB_14002a89a:
      }
    }
    if (puVar12 != (undefined8 *)0x0) {
      if (DAT_14011ca28 != 0) {
        iVar8 = (*DAT_14011ca60)(puVar12);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar12);
    }
    uVar27 = local_b0;
    if (bVar31) {
      do {
        if (*(char *)(param_1 + 0x3f) != '\0') {
LAB_14002a9ad:
          local_100 = (longlong *)CONCAT44(local_100._4_4_,*(undefined4 *)(local_c0 + 0x60));
          *(uint *)(local_c0 + 0x80) = local_d4;
          uVar27 = param_6 >> 2 & 3;
          if ((uVar27 != 0) &&
             (iVar7 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x28))
                                (*(longlong **)(param_1 + 0x10),uVar27), iVar7 != 0)) {
            goto LAB_14002acc7;
          }
          local_f8 = (ulonglong)local_d8;
          local_228[0] = local_120 * local_f8;
          param_3 = (char *)0x0;
          (**(code **)(**(longlong **)(param_1 + 8) + 0x50))(*(longlong **)(param_1 + 8),0x27);
          iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x30))
                            (*(longlong **)(param_1 + 8),local_228 + 0x1a);
          if (iVar7 != 0) {
LAB_14002aa32:
            goto LAB_14002acc7;
          }
          if (local_228[0x1a] < local_228[0]) {
            if ((longlong)(local_228[0x1a] + *(uint *)(param_1 + 0x58) * local_f8 + 0x10000) <
                local_228[0]) {
              param_3 = "database corruption";
              iVar7 = 0xb;
              piVar25 = (int *)0xf41b;
              FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",
                            2.65300971172837e-314,0xf41b);
              goto LAB_14002aa32;
            }
            lVar23 = **(longlong **)(param_1 + 8);
            if (lVar23 != 0) {
              param_3 = (char *)local_228;
              (**(code **)(lVar23 + 0x50))(*(longlong **)(param_1 + 8),5);
            }
          }
          pauVar17 = local_c8;
          local_d0 = (longlong *)(CONCAT44(local_d0._4_4_,param_6 >> 2) & 0xffffffff00000003);
          uVar27 = *(uint *)(*pauVar11 + 4);
          if ((int)uVar27 < 1) goto LAB_14002ac4b;
          puVar6 = *local_c8;
          local_f0 = (ulonglong)(local_d8 | 0x18);
          local_108 = 0;
          goto LAB_14002ab02;
        }
        param_3 = (char *)0x1;
        piVar25 = (int *)0xa;
        iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),3);
        if ((local_b8 == (code *)0x0) || (iVar7 != 5)) {
          if (iVar7 == 0) goto LAB_14002a9ad;
          lVar23 = local_c0;
          param_4 = local_b8;
          goto LAB_14002a130;
        }
        iVar7 = (*local_b8)(param_5);
      } while (iVar7 != 0);
      param_4 = local_b8;
      goto LAB_14002a04f;
    }
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(pauVar11);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar11);
    pauVar11 = (undefined1 (*) [16])0x0;
    lVar23 = local_c0;
    param_4 = local_b8;
    goto LAB_14002a136;
  }
  pauVar11 = (undefined1 (*) [16])0x0;
LAB_14002a04f:
  lVar23 = local_c0;
  iVar8 = 0;
  uVar27 = local_b0;
  goto joined_r0x00014002a144;
  while( true ) {
    if (*(int *)(local_130 + 0x198) != 0) {
      iVar7 = (uint)(*(char *)(local_130 + 99) == '\0') * 2 + 7;
      goto LAB_14002acc1;
    }
    uVar16 = (uint)local_108;
    if ((((uint)local_100 < uVar16) && (uVar16 <= local_d4)) && (uVar14 <= (uint)local_120)) {
      piVar25 = (int *)((uVar16 - 1) * local_f0 + 0x38);
      param_3 = (char *)(ulonglong)local_d8;
      iVar7 = (**(code **)(**(longlong **)(local_e8 + 0x10) + 0x10))();
      if (iVar7 != 0) goto LAB_14002acc1;
      piVar25 = (int *)((uVar14 - 1) * local_f8);
      param_3 = (char *)(ulonglong)uVar20;
      iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x18))
                        (*(longlong **)(param_1 + 8),param_8);
      if (iVar7 != 0) goto LAB_14002acc1;
      uVar27 = *(uint *)(*local_c8 + 4);
    }
    if ((int)uVar27 < 1) break;
LAB_14002ab02:
    uVar20 = local_d8;
    param_1 = local_e8;
    uVar16 = *(uint *)*local_c8;
    uVar14 = 0xffffffff;
    plVar19 = (longlong *)(ulonglong)uVar27;
    do {
      param_3 = (char *)plVar19;
      plVar19 = (longlong *)((longlong)param_3 + -1);
      piVar25 = (int *)((longlong)plVar19 * 0x20);
      iVar7 = *(int *)(pauVar17 + 2)[(longlong)plVar19 * 2];
      iVar8 = *(int *)(puVar6 + 8 + (longlong)plVar19 * 0x20);
      if (iVar8 < iVar7) {
        piVar25 = (int *)((longlong)piVar25 + (longlong)(puVar6 + 8));
        puVar26 = (ushort *)((longlong)iVar8 * 2 + *(longlong *)(piVar25 + 2));
        do {
          iVar8 = iVar8 + 1;
          uVar3 = *(uint *)(*(longlong *)(piVar25 + 4) + (ulonglong)*puVar26 * 4);
          if (uVar16 < uVar3) {
            if (uVar3 < uVar14) {
              local_108 = (ulonglong)((uint)*puVar26 + piVar25[7]);
              uVar14 = uVar3;
            }
            break;
          }
          *piVar25 = iVar8;
          puVar26 = puVar26 + 1;
        } while (iVar8 != iVar7);
      }
    } while (1 < (longlong)param_3);
    *(uint *)*local_c8 = uVar14;
    if (uVar14 == 0xffffffff) {
      iVar7 = 0;
      pauVar11 = local_c8;
      uVar27 = (uint)local_d0;
      uVar16 = local_ac;
      goto LAB_14002acc7;
    }
  }
LAB_14002ac4b:
  *(undefined4 *)*local_c8 = 0xffffffff;
  iVar7 = 0;
LAB_14002acc1:
  pauVar11 = local_c8;
  uVar27 = (uint)local_d0;
  uVar16 = local_ac;
LAB_14002acc7:
  lVar23 = **(longlong **)(param_1 + 8);
  if (lVar23 != 0) {
    param_3 = (char *)0x0;
    (**(code **)(lVar23 + 0x50))(*(longlong **)(param_1 + 8),0x25);
  }
  if ((iVar7 == 0) &&
     ((local_d4 != *(uint *)(**(longlong **)(param_1 + 0x30) + 0x10) ||
      ((iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x20))
                          (*(longlong **)(param_1 + 8),
                           (ulonglong)local_d8 * (ulonglong)*(uint *)(param_1 + 0x5c)), iVar7 == 0
       && ((uVar27 == 0 ||
           (iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x28))
                              (*(longlong **)(param_1 + 8),uVar27), iVar7 == 0)))))))) {
    *(uint *)(local_c0 + 0x60) = local_d4;
    iVar7 = 0;
  }
  if (*(char *)(param_1 + 0x3f) == '\0') {
    param_3 = (char *)0x1;
    piVar25 = (int *)0x9;
    (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),3);
  }
  lVar23 = local_c0;
  param_4 = local_b8;
LAB_14002a130:
  uVar27 = local_b0;
LAB_14002a136:
  iVar8 = 0;
  if (iVar7 != 5) {
    iVar8 = iVar7;
  }
joined_r0x00014002a144:
  iVar7 = iVar8;
  if (((uVar16 != 0) && (iVar7 == 0)) &&
     ((iVar7 = 5, *(uint *)(param_1 + 0x58) <= *(uint *)(lVar23 + 0x60) &&
      (iVar7 = 0, 1 < (int)uVar16)))) {
    FUN_140006080(4,(longlong)local_228,(longlong *)param_3,(longlong)piVar25);
    do {
      if (*(char *)(param_1 + 0x3f) != '\0') {
LAB_14002a1e0:
        iVar7 = 0;
        if (uVar16 == 3) {
          FUN_140024520(param_1,(int)local_228[0]);
          iVar7 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x20))
                            (*(longlong **)(param_1 + 0x10),0);
        }
        if (*(char *)(param_1 + 0x3f) == '\0') {
          (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),4,4,9);
        }
        goto LAB_14002a228;
      }
      iVar7 = (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),4,4,10)
      ;
      if (((code *)param_4 == (code *)0x0) || (iVar7 != 5)) {
        if (iVar7 == 0) goto LAB_14002a1e0;
        goto LAB_14002a228;
      }
      iVar7 = (*(code *)param_4)(param_5);
    } while (iVar7 != 0);
    iVar7 = 5;
  }
LAB_14002a228:
  if (pauVar11 != (undefined1 (*) [16])0x0) {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(pauVar11);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar11);
  }
LAB_14002a259:
  if (iVar7 != 5) {
    if (iVar7 != 0) goto joined_r0x000140029dcb;
  }
  if (param_9 != (undefined4 *)0x0) {
    *param_9 = *(undefined4 *)(param_1 + 0x58);
  }
  if (param_10 != (undefined4 *)0x0) {
    *param_10 = *(undefined4 *)(**(longlong **)(param_1 + 0x30) + 0x60);
  }
joined_r0x000140029dcb:
  if (local_dc != 0) {
    *(undefined1 (*) [16])(param_1 + 0x68) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(param_1 + 0x58) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(param_1 + 0x48) = (undefined1  [16])0x0;
  }
  if (*(char *)(param_1 + 0x40) != '\0') {
    if (*(char *)(param_1 + 0x3f) == '\0') {
      (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),0,1,9);
    }
    *(undefined1 *)(param_1 + 0x40) = 0;
    *(undefined4 *)(param_1 + 0x7c) = 0;
    *(undefined1 *)(param_1 + 0x43) = 0;
  }
  if (*(char *)(param_1 + 0x41) != '\0') {
    if (*(char *)(param_1 + 0x3f) == '\0') {
      (**(code **)(**(longlong **)(param_1 + 8) + 0x70))(*(longlong **)(param_1 + 8),1,1,9);
    }
    *(undefined1 *)(param_1 + 0x41) = 0;
  }
  iVar8 = 5;
  if (iVar7 != 0) {
    iVar8 = iVar7;
  }
  if (uVar27 == uVar16) {
    iVar8 = iVar7;
  }
  return iVar8;
}

