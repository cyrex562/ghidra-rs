
int whereLoopAddBtreeIndex(undefined8 *param_1,long param_2,long param_3,uint param_4)

{
  short *psVar1;
  uint uVar2;
  undefined4 uVar3;
  byte bVar4;
  ushort uVar5;
  undefined2 uVar6;
  ushort uVar7;
  undefined2 uVar8;
  ushort uVar9;
  short sVar10;
  ushort uVar11;
  ushort uVar12;
  int iVar13;
  bool bVar14;
  undefined2 uVar15;
  int iVar16;
  long *plVar17;
  undefined8 uVar18;
  byte bVar19;
  short sVar20;
  uint uVar21;
  uint uVar22;
  ushort *puVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  ulong uVar27;
  ulong uVar28;
  ulong uVar29;
  long *plVar30;
  uint uVar31;
  long lVar32;
  short sVar33;
  short sVar34;
  ulong uVar35;
  int iVar36;
  ulong *puVar37;
  uint uVar38;
  ulong uVar39;
  long lVar40;
  long *plVar41;
  short sVar42;
  uint uVar43;
  long *local_100;
  long *plStack_f8;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined1 local_b8;
  undefined2 local_b7;
  uint local_b4;
  undefined4 uStack_b0;
  undefined4 local_ac;
  short local_80;
  
  plVar41 = *(long **)*param_1;
  lVar40 = *plVar41;
  if (*(char *)(lVar40 + 99) == '\0') {
    puVar37 = (ulong *)param_1[3];
    local_d8 = param_1[1];
    uVar2 = (uint)puVar37[5];
    uVar5 = (ushort)puVar37[3];
    uVar39 = (ulong)uVar5;
    uVar6 = *(undefined2 *)((long)puVar37 + 0x1a);
    local_ac = *(undefined4 *)(param_2 + 0x40);
    local_b4 = 0x1bf;
    if ((uVar2 & 0x20) != 0) {
      local_b4 = 0x18;
    }
    local_80 = *(short *)(*(long *)(param_3 + 8) + uVar39 * 2);
    uVar7 = *(ushort *)((long)puVar37 + 0x2e);
    if ((*(ushort *)(param_3 + 99) & 4) != 0) {
      local_b4 = local_b4 & 0xffffff83;
    }
    uVar8 = *(undefined2 *)((long)puVar37 + 0x1c);
    uStack_b0 = 0;
    uVar27 = *puVar37;
    uVar9 = *(ushort *)((long)puVar37 + 0x2c);
    sVar10 = *(short *)((long)puVar37 + 0x16);
    local_c8 = 0;
    uStack_c0 = 0;
    local_b8 = 0;
    uVar31 = (uint)uVar9;
    local_b7 = 0x101;
    uStack_d0 = local_d8;
    if ((long)local_80 == -2) {
      local_c8 = *(undefined8 *)(*(long *)(param_3 + 0x40) + uVar39 * 8);
      uStack_c0 = *(undefined8 *)(*(long *)(param_3 + 0x50) + uVar39 * 0x18 + 8);
      local_80 = -2;
      plVar17 = (long *)whereScanInitIndexExpr(&local_d8);
    }
    else {
      if (*(short *)(*(long *)(param_3 + 0x18) + 0x34) == local_80) {
        local_80 = -1;
      }
      else if (-1 < local_80) {
        local_c8 = *(undefined8 *)(*(long *)(param_3 + 0x40) + uVar39 * 8);
        local_b8 = *(undefined1 *)
                    (*(long *)(*(long *)(param_3 + 0x18) + 8) + (long)local_80 * 0x10 + 9);
      }
      plVar17 = (long *)whereScanNext(&local_d8);
    }
    puVar23 = *(ushort **)(param_3 + 0x10);
    *(undefined2 *)((long)puVar37 + 0x12) = 0;
    uVar43 = 0;
    uVar28 = (ulong)(short)*puVar23;
    if (10 < (long)uVar28) {
      iVar16 = 0x28;
      uVar35 = uVar28;
      uVar29 = uVar28;
      if (0xff < *puVar23) {
        do {
          uVar29 = uVar35 >> 4;
          iVar16 = iVar16 + 0x28;
          bVar14 = 0xfff < uVar35;
          uVar35 = uVar29;
        } while (bVar14);
      }
      uVar35 = uVar29;
      if (0xf < uVar29) {
        do {
          uVar29 = uVar35 >> 1;
          iVar16 = iVar16 + 10;
          bVar14 = 0x1f < uVar35;
          uVar35 = uVar29;
        } while (bVar14);
      }
      uVar43 = (iVar16 + (uint)*(ushort *)
                                ("0123456789:;<=>?`abcdefghijklmno" + (uVar29 & 7) * 2 + 0x20)) -
               0x2b;
    }
    sVar42 = (short)uVar43;
    uVar38 = (uint)uVar5;
    if (plVar17 == (long *)0x0) {
LAB_010cee3c:
      iVar16 = 0;
    }
    else {
      iVar13 = (int)sVar42;
      local_100 = (long *)0x0;
      plStack_f8 = (long *)0x0;
      do {
        uVar11 = *(ushort *)((long)plVar17 + 0x14);
        if ((uVar11 == 0x100) || ((*(ushort *)((long)plVar17 + 0x12) >> 7 & 1) != 0)) {
          sVar20 = *(short *)(*(long *)(param_3 + 8) + uVar39 * 2);
          if ((long)sVar20 < 0) {
            if (sVar20 != -1) goto LAB_010ce6ac;
          }
          else if ((*(byte *)(*(long *)(*(long *)(param_3 + 0x18) + 8) + (long)sVar20 * 0x10 + 8) &
                   0xf) == 0) goto LAB_010ce6ac;
LAB_010ce6cc:
          iVar16 = 0;
        }
        else {
LAB_010ce6ac:
          if ((((puVar37[1] & plVar17[5]) != 0) ||
              ((uVar11 == 0x10 && ((*(ushort *)((long)plVar17 + 0x12) >> 8 & 1) != 0)))) ||
             (((*(byte *)(param_2 + 0x3c) >> 3 & 1) != 0 && ((*(byte *)(*plVar17 + 4) & 1) == 0))))
          goto LAB_010ce6cc;
          if ((*(char *)(param_3 + 0x62) == '\0') || (*(ushort *)(param_3 + 0x5e) - 1 != uVar38)) {
            bVar19 = 1;
          }
          else {
            bVar19 = 2;
          }
          bVar4 = *(byte *)(param_1 + 5);
          *(uint *)(puVar37 + 5) = uVar2;
          *(byte *)(param_1 + 5) = bVar4 | bVar19;
          *(ushort *)(puVar37 + 3) = uVar5;
          *(undefined2 *)((long)puVar37 + 0x1c) = uVar8;
          *(undefined2 *)((long)puVar37 + 0x1a) = uVar6;
          *(ushort *)((long)puVar37 + 0x2c) = uVar9;
          iVar16 = whereLoopResize(lVar40,puVar37,uVar31 + 1);
          if (iVar16 != 0) goto LAB_010cee3c;
          uVar35 = plVar17[5];
          plVar30 = (long *)puVar37[7];
          uVar29 = puVar37[1];
          uVar12 = *(ushort *)((long)puVar37 + 0x2c) + 1;
          plVar30[*(ushort *)((long)puVar37 + 0x2c)] = (long)plVar17;
          *(ushort *)((long)puVar37 + 0x2c) = uVar12;
          *puVar37 = (uVar35 | uVar27) & (uVar29 ^ 0xffffffffffffffff);
          if ((uVar11 & 1) == 0) {
            if ((uVar11 & 0x82) != 0) {
              sVar20 = *(short *)(*(long *)(param_3 + 8) + uVar39 * 2);
              uVar35 = puVar37[5];
              uVar24 = (uint)uVar35 | 1;
              *(uint *)(puVar37 + 5) = uVar24;
              if (sVar20 == -1) {
LAB_010ce7f8:
                uVar24 = 0x1001;
LAB_010ce7fc:
                uVar24 = (uint)uVar35 | uVar24;
                *(uint *)(puVar37 + 5) = uVar24;
              }
              else if ((((param_4 & 0xffff) == 0) && (-1 < sVar20)) &&
                      (*(ushort *)(param_3 + 0x5e) - 1 == uVar38)) {
                if (((*(ushort *)(param_3 + 99) >> 3 & 1) != 0) ||
                   (((*(ushort *)(param_3 + 0x5e) == 1 && (uVar11 == 2)) &&
                    (*(char *)(param_3 + 0x62) != '\0')))) goto LAB_010ce7f8;
                uVar24 = 0x10001;
                goto LAB_010ce7fc;
              }
              if (local_b7._1_1_ < 2) {
joined_r0x010ce8ec:
                uVar25 = uVar24 >> 1 & 1;
                uVar21 = 0;
                uVar26 = uVar24;
                goto joined_r0x010cea4c;
              }
              uVar26 = uVar24 | 0x200000;
              *(uint *)(puVar37 + 5) = uVar26;
joined_r0x010ceb2c:
              uVar22 = 0;
              uVar21 = 0;
              if ((uVar24 & 2) != 0) goto LAB_010ceb98;
              goto LAB_010ce9ac;
            }
            if ((uVar11 >> 8 & 1) != 0) {
              uVar35 = puVar37[5];
              uVar21 = 0;
              uVar26 = (uint)uVar35 | 8;
              *(uint *)(puVar37 + 5) = uVar26;
              uVar25 = (uint)uVar35 & 2;
              goto joined_r0x010cea4c;
            }
            if ((uVar11 & 0x24) != 0) {
              uVar3 = *(undefined4 *)(param_2 + 0x40);
              *(uint *)(puVar37 + 5) = (uint)puVar37[5] | 0x22;
              uVar15 = whereRangeVectorLen(plVar41,uVar3,param_3,uVar39,plVar17);
              *(undefined2 *)((long)puVar37 + 0x1a) = uVar15;
              plStack_f8 = plVar17;
              if ((*(ushort *)((long)plVar17 + 0x12) >> 8 & 1) == 0) {
                uVar24 = (uint)puVar37[5];
                local_100 = (long *)0x0;
                goto joined_r0x010ce8ec;
              }
              iVar16 = whereLoopResize(lVar40,puVar37,*(ushort *)((long)puVar37 + 0x2c) + 1);
              if (iVar16 == 0) {
                uVar12 = *(ushort *)((long)puVar37 + 0x2c);
                uVar24 = (uint)puVar37[5];
                local_100 = plVar17 + 7;
                *(long **)(puVar37[7] + (ulong)uVar12 * 8) = plVar17 + 7;
                uVar26 = uVar24 | 0x10;
                *(ushort *)((long)puVar37 + 0x2c) = uVar12 + 1;
                *(uint *)(puVar37 + 5) = uVar26;
                *(undefined2 *)((long)puVar37 + 0x1c) = 1;
                goto joined_r0x010ceb2c;
              }
              goto LAB_010cee3c;
            }
            uVar3 = *(undefined4 *)(param_2 + 0x40);
            *(uint *)(puVar37 + 5) = (uint)puVar37[5] | 0x12;
            uVar15 = whereRangeVectorLen(plVar41,uVar3,param_3,uVar39,plVar17);
            uVar26 = (uint)puVar37[5];
            *(undefined2 *)((long)puVar37 + 0x1c) = uVar15;
            local_100 = plVar17;
            if ((uVar26 >> 5 & 1) != 0) {
              uVar21 = 0;
              plStack_f8 = *(long **)(puVar37[7] + (ulong)*(ushort *)((long)puVar37 + 0x2c) * 8 +
                                     -0x10);
              uVar25 = uVar26 >> 1 & 1;
              goto joined_r0x010cea4c;
            }
            if ((uVar26 >> 1 & 1) == 0) {
              uVar21 = 0;
              plStack_f8 = (long *)0x0;
              goto LAB_010ce9ac;
            }
            sVar20 = *(short *)((long)puVar37 + 0x16);
            plStack_f8 = (long *)0x0;
            uVar22 = 0;
            sVar33 = sVar20;
LAB_010cebd4:
            uVar21 = uVar22;
            local_100 = plVar17;
            if ((short)plVar17[2] < 1) {
              sVar34 = (short)plVar17[2] + sVar33;
            }
            else {
              sVar34 = sVar33 + -0x14;
              if ((*(ushort *)((long)plVar17 + 0x12) & 0x80) != 0) {
                sVar34 = sVar33;
              }
            }
joined_r0x010cec1c:
            if (((plStack_f8 != (long *)0x0) && (local_100 != (long *)0x0)) &&
               (0 < (short)plStack_f8[2])) {
              sVar33 = sVar34 + -0x14;
              if ((short)local_100[2] < 1) {
                sVar33 = sVar34;
              }
              sVar34 = sVar33;
            }
            iVar36 = (int)sVar34;
            iVar16 = (-(uint)(plStack_f8 != (long *)0x0) - (uint)(local_100 != (long *)0x0)) +
                     (int)sVar20;
            if (iVar36 < 0xb) {
              iVar36 = 10;
            }
            if (iVar36 <= iVar16) {
              iVar16 = iVar36;
            }
            sVar20 = (short)iVar16;
LAB_010cec50:
            sVar33 = 0;
            iVar16 = (int)*(short *)(*(long *)(param_2 + 0x20) + 0x3c);
            if (iVar16 != 0) {
              sVar33 = (short)((*(short *)(param_3 + 0x5c) * 0xf) / iVar16);
            }
            sVar34 = sVar33 + sVar20 + 1;
            iVar16 = (int)sVar34;
            if (sVar42 < iVar16) {
              if (iVar16 <= iVar13 + 0x31) {
                if (iVar13 + 0x1f < iVar16) {
                  sVar34 = sVar33 + sVar20 + 2;
                }
                else {
                  sVar34 = (ushort)(byte)sqlite3LogEstAdd_x[(long)iVar16 - (long)sVar42] + sVar34;
                }
              }
            }
            else {
              sVar34 = sVar42;
              if ((iVar13 + -0x31 <= iVar16) && (sVar34 = sVar42 + 1, iVar13 + -0x1f <= iVar16)) {
                sVar34 = sVar42 + (ushort)(byte)sqlite3LogEstAdd_x[(long)sVar42 - (long)iVar16];
              }
            }
            if ((uVar26 & 0x140) == 0) {
              sVar33 = sVar20 + 0x10;
              iVar16 = (int)sVar34;
              iVar36 = (int)sVar33;
              if (iVar16 < iVar36) {
                if (iVar16 + 0x31 < iVar36) {
                  sVar34 = sVar33;
                }
                else if (iVar16 + 0x1f < iVar36) {
                  sVar34 = sVar20 + 0x11;
                }
                else {
                  sVar34 = sVar33 + (ushort)(byte)sqlite3LogEstAdd_x[(long)iVar36 - (long)sVar34];
                }
              }
              else if (iVar16 <= iVar36 + 0x31) {
                if (iVar36 + 0x1f < iVar16) {
                  sVar34 = sVar34 + 1;
                }
                else {
                  sVar34 = sVar34 + (ushort)(byte)sqlite3LogEstAdd_x[(long)sVar34 - (long)iVar36];
                }
              }
            }
            uVar18 = param_1[1];
            sVar33 = (short)(param_4 + uVar21);
            *(short *)((long)puVar37 + 0x14) = sVar34 + sVar33;
            *(short *)((long)puVar37 + 0x16) = sVar33 + sVar20;
            whereLoopOutputAdjust(uVar18,puVar37,uVar28);
            iVar16 = whereLoopInsert(param_1,puVar37);
            if (((uint)puVar37[5] & 2) != 0) {
              sVar20 = sVar10;
            }
            *(short *)((long)puVar37 + 0x16) = sVar20;
            if (((((uint)puVar37[5] >> 4 & 1) == 0) &&
                ((ushort)puVar37[3] < *(ushort *)(param_3 + 0x60))) &&
               (((ushort)puVar37[3] < *(ushort *)(param_3 + 0x5e) ||
                ((*(ushort *)(param_3 + 99) & 3) != 2)))) {
              whereLoopAddBtreeIndex(param_1,param_2,param_3,param_4 + uVar21);
            }
            *(short *)((long)puVar37 + 0x16) = sVar10;
          }
          else {
            lVar32 = *plVar17;
            if ((*(byte *)(lVar32 + 5) >> 3 & 1) == 0) {
              uVar21 = 0;
              if (*(uint **)(lVar32 + 0x20) == (uint *)0x0) goto LAB_010ce904;
              uVar21 = **(uint **)(lVar32 + 0x20);
              uVar35 = (ulong)(int)uVar21;
              if (uVar21 == 0) {
LAB_010ce850:
                uVar21 = 0;
                uVar12 = *(ushort *)(param_3 + 99);
                goto joined_r0x010ce858;
              }
              if (uVar21 < 8) {
                if (uVar21 == 1) goto LAB_010ce850;
                sVar20 = 0x28;
                do {
                  bVar14 = uVar35 < 4;
                  uVar35 = uVar35 << 1;
                  sVar20 = sVar20 + -10;
                } while (bVar14);
              }
              else {
                sVar20 = 0x28;
                uVar29 = uVar35;
                if (0xff < uVar21) {
                  do {
                    uVar35 = uVar29 >> 4;
                    sVar20 = sVar20 + 0x28;
                    bVar14 = 0xfff < uVar29;
                    uVar29 = uVar35;
                  } while (bVar14);
                }
                uVar29 = uVar35;
                if (0xf < uVar35) {
                  do {
                    uVar35 = uVar29 >> 1;
                    sVar20 = sVar20 + 10;
                    bVar14 = 0x1f < uVar29;
                    uVar29 = uVar35;
                  } while (bVar14);
                }
              }
              uVar21 = (uint)(short)(sVar20 + *(short *)("0123456789:;<=>?`abcdefghijklmno" +
                                                        (uVar35 & 7) * 2 + 0x20) + -10);
              if ((*(ushort *)(param_3 + 99) >> 7 & 1) != 0) goto LAB_010ce90c;
LAB_010ce99c:
              uVar35 = puVar37[5];
              uVar26 = (uint)uVar35 | 4;
              *(uint *)(puVar37 + 5) = uVar26;
              uVar25 = (uint)uVar35 & 2;
joined_r0x010cea4c:
              uVar22 = uVar21;
              if (uVar25 != 0) {
LAB_010ceb98:
                sVar20 = *(short *)((long)puVar37 + 0x16);
                sVar33 = sVar20;
                if (plStack_f8 != (long *)0x0) {
                  if ((short)plStack_f8[2] < 1) {
                    sVar33 = (short)plStack_f8[2] + sVar20;
                  }
                  else {
                    sVar33 = sVar20 + -0x14;
                    if ((*(ushort *)((long)plStack_f8 + 0x12) & 0x80) != 0) {
                      sVar33 = sVar20;
                    }
                  }
                }
                plVar17 = local_100;
                uVar21 = uVar22;
                sVar34 = sVar33;
                if (local_100 != (long *)0x0) goto LAB_010cebd4;
                goto joined_r0x010cec1c;
              }
LAB_010ce9ac:
              uVar12 = (short)puVar37[3] + 1;
              *(ushort *)(puVar37 + 3) = uVar12;
              if (((short)plVar17[2] < 1) && (-1 < *(short *)(*(long *)(param_3 + 8) + uVar39 * 2)))
              {
                sVar20 = ((short)plVar17[2] - (short)uVar21) + *(short *)((long)puVar37 + 0x16);
              }
              else {
                psVar1 = (short *)(*(long *)(param_3 + 0x10) + (ulong)uVar12 * 2);
                sVar20 = (*psVar1 - psVar1[-1]) + *(short *)((long)puVar37 + 0x16);
                if ((uVar11 & 0x100) != 0) {
                  sVar20 = sVar20 + 10;
                }
              }
              goto LAB_010cec50;
            }
            if (uVar12 < 2) {
              uVar21 = 0x2e;
            }
            else {
              uVar35 = (ulong)(uVar12 - 1);
              uVar25 = 0x2e;
              do {
                uVar21 = uVar25;
                if (((long *)*plVar30 != (long *)0x0) && (uVar21 = 0, *(long *)*plVar30 != lVar32))
                {
                  uVar21 = uVar25;
                }
                uVar35 = uVar35 - 1;
                plVar30 = plVar30 + 1;
                uVar25 = uVar21;
              } while (uVar35 != 0);
            }
LAB_010ce904:
            uVar12 = *(ushort *)(param_3 + 99);
joined_r0x010ce858:
            if ((uVar12 >> 7 & 1) == 0) goto LAB_010ce99c;
LAB_010ce90c:
            if (iVar13 < 10) goto LAB_010ce99c;
            if ((int)uVar21 < 0xb) {
              uVar25 = 0;
            }
            else {
              uVar29 = (ulong)uVar21;
              iVar16 = 0x28;
              uVar35 = uVar29;
              if (0xff < uVar21) {
                do {
                  uVar29 = uVar35 >> 4;
                  iVar16 = iVar16 + 0x28;
                  bVar14 = 0xfff < uVar35;
                  uVar35 = uVar29;
                } while (bVar14);
              }
              uVar35 = uVar29;
              if (0xf < uVar29) {
                do {
                  uVar29 = uVar35 >> 1;
                  iVar16 = iVar16 + 10;
                  bVar14 = 0x1f < uVar35;
                  uVar35 = uVar29;
                } while (bVar14);
              }
              uVar25 = (iVar16 + (uint)*(ushort *)
                                        ("0123456789:;<=>?`abcdefghijklmno" +
                                        (uVar29 & 7) * 2 + 0x20)) - 0x2b & 0xffff;
            }
            if ((((uint)*(ushort *)(*(long *)(param_3 + 0x10) + uVar39 * 2) -
                 (uVar21 + (uVar43 & 0xffff))) + uVar25 + 10 >> 0xf & 1) == 0) goto LAB_010ce99c;
            if (((short)param_4 < 2) && ((*(byte *)(lVar40 + 0x5e) >> 1 & 1) == 0)) {
              *(uint *)(puVar37 + 5) = (uint)puVar37[5] | 0x100000;
              goto LAB_010ce99c;
            }
            iVar16 = 0;
          }
        }
        plVar17 = (long *)whereScanNext(&local_d8);
      } while ((iVar16 == 0) && (plVar17 != (long *)0x0));
    }
    *(ushort *)(puVar37 + 3) = uVar5;
    *(uint *)(puVar37 + 5) = uVar2;
    *puVar37 = uVar27;
    *(undefined2 *)((long)puVar37 + 0x1a) = uVar6;
    *(undefined2 *)((long)puVar37 + 0x1c) = uVar8;
    *(ushort *)((long)puVar37 + 0x2e) = uVar7;
    *(short *)((long)puVar37 + 0x16) = sVar10;
    *(ushort *)((long)puVar37 + 0x2c) = uVar9;
    if (((uVar38 == uVar7) &&
        ((((lVar32 = uVar39 + 1, (uint)lVar32 < (uint)*(ushort *)(param_3 + 0x5e) &&
           (uVar38 == uVar31)) && ((*(ushort *)(param_3 + 99) & 0xc0) == 0x80)) &&
         (((*(byte *)(lVar40 + 0x5d) >> 6 & 1) == 0 &&
          (0x29 < *(short *)(*(long *)(param_3 + 0x10) + lVar32 * 2))))))) &&
       (iVar16 = whereLoopResize(lVar40,puVar37,uVar31 + 1), iVar16 == 0)) {
      uVar7 = *(ushort *)((long)puVar37 + 0x2c);
      sVar42 = *(short *)((long)puVar37 + 0x16);
      *(short *)(puVar37 + 3) = (short)puVar37[3] + 1;
      *(short *)((long)puVar37 + 0x2e) = *(short *)((long)puVar37 + 0x2e) + 1;
      lVar40 = *(long *)(param_3 + 0x10);
      *(ushort *)((long)puVar37 + 0x2c) = uVar7 + 1;
      uVar27 = puVar37[5];
      uVar9 = *(ushort *)(lVar40 + uVar39 * 2);
      uVar11 = *(ushort *)(lVar40 + lVar32 * 2);
      *(undefined8 *)(puVar37[7] + (ulong)uVar7 * 8) = 0;
      iVar13 = (uint)uVar9 - (uint)uVar11;
      *(uint *)(puVar37 + 5) = (uint)uVar27 | 0x8000;
      *(short *)((long)puVar37 + 0x16) = sVar42 - (short)iVar13;
      whereLoopAddBtreeIndex(param_1,param_2,param_3,param_4 + iVar13 + 5);
      *(ushort *)(puVar37 + 3) = uVar5;
      *(ushort *)((long)puVar37 + 0x2e) = uVar5;
      *(short *)((long)puVar37 + 0x16) = sVar10;
      *(uint *)(puVar37 + 5) = uVar2;
    }
  }
  else {
    iVar16 = 7;
  }
  return iVar16;
}

