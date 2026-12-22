
int whereLoopAddBtreeIndex(undefined8 *param_1,long param_2,long param_3,short param_4)

{
  long *plVar1;
  undefined2 uVar2;
  short sVar3;
  short sVar4;
  ushort uVar5;
  undefined4 uVar6;
  uint uVar7;
  uint uVar8;
  undefined4 uVar9;
  long *plVar10;
  long lVar11;
  ulong *puVar12;
  undefined8 uVar13;
  short *psVar14;
  long lVar15;
  bool bVar16;
  long lVar17;
  short sVar18;
  ulong uVar19;
  byte bVar20;
  ushort uVar21;
  short sVar22;
  undefined2 uVar23;
  short sVar24;
  uint uVar25;
  int iVar26;
  uint uVar27;
  long *plVar28;
  long *plVar29;
  ulong uVar30;
  ushort uVar31;
  uint uVar32;
  int iVar33;
  uint uVar34;
  uint uVar35;
  short sVar36;
  uint uVar37;
  ushort uVar38;
  ulong uVar39;
  long in_FS_OFFSET;
  bool bVar40;
  short local_114;
  undefined2 local_110;
  long *local_e8;
  long *local_e0;
  short local_d4;
  short local_ba;
  undefined1 local_b8 [34];
  byte local_96;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  plVar10 = *(long **)*param_1;
  lVar11 = *plVar10;
  if (*(char *)(lVar11 + 99) == '\0') {
    puVar12 = (ulong *)param_1[3];
    uVar6 = (undefined4)puVar12[5];
    uVar7 = *(uint *)((long)puVar12 + 0x2c);
    uVar19 = puVar12[3];
    uVar8 = (uint)uVar19;
    uVar2 = *(undefined2 *)((long)puVar12 + 0x1c);
    uVar13 = *(undefined8 *)((long)puVar12 + 0x16);
    uVar32 = uVar8 & 0xffff;
    uVar25 = uVar7 & 0xffff;
    uVar39 = *puVar12;
    sVar3 = *(short *)((long)puVar12 + 0x16);
    plVar28 = (long *)whereScanInit(local_b8,param_1[1],*(undefined4 *)(param_2 + 0x40));
    psVar14 = *(short **)(param_3 + 0x10);
    *(undefined2 *)((long)puVar12 + 0x12) = 0;
    local_ba = 0;
    sVar4 = *psVar14;
    if (10 < sVar4) {
      uVar30 = (ulong)sVar4;
      lVar17 = 0x3f;
      if (uVar30 != 0) {
        for (; uVar30 >> lVar17 == 0; lVar17 = lVar17 + -1) {
        }
      }
      iVar26 = (int)lVar17 + -3;
      local_ba = *(short *)(a_58 + (ulong)((uint)(uVar30 >> ((byte)iVar26 & 0x3f)) & 7) * 2) + -3 +
                 ((ushort)iVar26 & 0xff) * 10;
    }
    if (plVar28 == (long *)0x0) {
LAB_00441cc6:
      iVar26 = 0;
    }
    else {
      local_e8 = (long *)0x0;
      bVar16 = 9 < local_ba;
      lVar17 = (ulong)uVar32 * 2;
      local_e0 = (long *)0x0;
      do {
        uVar5 = *(ushort *)((long)plVar28 + 0x14);
        if ((uVar5 == 0x100) || ((*(byte *)((long)plVar28 + 0x12) & 0x80) != 0)) {
          sVar36 = *(short *)(*(long *)(param_3 + 8) + lVar17);
          if (sVar36 < 0) {
            if (sVar36 != -1) goto LAB_004416f6;
          }
          else if ((*(byte *)((long)sVar36 * 0x10 + *(long *)(*(long *)(param_3 + 0x18) + 8) + 8) &
                   0xf) == 0) goto LAB_004416f6;
LAB_00441970:
          bVar40 = true;
          iVar26 = 0;
        }
        else {
LAB_004416f6:
          if ((((plVar28[5] & puVar12[1]) != 0) || ((plVar28[2] & 0xffff01000000U) == 0x1001000000))
             || (((*(byte *)(param_2 + 0x3c) & 8) != 0 && ((*(byte *)(*plVar28 + 4) & 1) == 0))))
          goto LAB_00441970;
          if ((*(char *)(param_3 + 0x62) == '\0') || (uVar32 != *(ushort *)(param_3 + 0x5e) - 1)) {
            bVar20 = *(byte *)(param_1 + 5) | 1;
          }
          else {
            bVar20 = *(byte *)(param_1 + 5) | 2;
          }
          *(byte *)(param_1 + 5) = bVar20;
          *(undefined4 *)(puVar12 + 5) = uVar6;
          *(uint *)(puVar12 + 3) = uVar8;
          *(undefined2 *)((long)puVar12 + 0x1c) = uVar2;
          local_110 = (undefined2)uVar7;
          *(undefined2 *)((long)puVar12 + 0x2c) = local_110;
          iVar26 = whereLoopResize(lVar11,puVar12,uVar25 + 1);
          if (iVar26 != 0) goto LAB_00441cc6;
          uVar38 = *(ushort *)((long)puVar12 + 0x2c);
          plVar29 = (long *)puVar12[7];
          uVar30 = puVar12[1];
          uVar31 = uVar38 + 1;
          *(ushort *)((long)puVar12 + 0x2c) = uVar31;
          plVar29[uVar38] = (long)plVar28;
          *puVar12 = (uVar39 | plVar28[5]) & ~uVar30;
          uVar38 = uVar5 & 1;
          if ((uVar5 & 1) == 0) {
            if ((uVar5 & 0x82) != 0) {
              uVar37 = (uint)puVar12[5];
              sVar36 = *(short *)(*(long *)(param_3 + 8) + lVar17);
              uVar27 = uVar37 | 1;
              *(uint *)(puVar12 + 5) = uVar27;
              if (sVar36 == -1) {
LAB_00441a60:
                uVar27 = uVar37 | 0x1001;
                *(uint *)(puVar12 + 5) = uVar27;
              }
              else if (((-1 < sVar36) && (param_4 == 0)) &&
                      (uVar32 == *(ushort *)(param_3 + 0x5e) - 1)) {
                if (((*(byte *)(param_3 + 99) & 8) != 0) ||
                   (((*(ushort *)(param_3 + 0x5e) == 1 && (*(char *)(param_3 + 0x62) != '\0')) &&
                    (uVar5 == 2)))) goto LAB_00441a60;
                uVar27 = uVar37 | 0x10001;
                *(uint *)(puVar12 + 5) = uVar27;
              }
              uVar37 = uVar27;
              if (local_96 < 2) goto LAB_00441818;
              uVar37 = uVar27 | 0x200000;
              *(uint *)(puVar12 + 5) = uVar37;
              if ((uVar27 & 2) == 0) goto LAB_00441822;
              goto LAB_00441a90;
            }
            if ((uVar5 & 0x100) != 0) {
              uVar37 = (uint)puVar12[5] | 8;
              *(uint *)(puVar12 + 5) = uVar37;
              goto LAB_00441818;
            }
            uVar9 = *(undefined4 *)(param_2 + 0x40);
            uVar38 = uVar5 & 0x24;
            if ((uVar5 & 0x24) == 0) {
              *(uint *)(puVar12 + 5) = (uint)puVar12[5] | 0x12;
              uVar23 = whereRangeVectorLen(plVar10,uVar9,param_3,uVar32);
              uVar37 = (uint)puVar12[5];
              *(undefined2 *)((long)puVar12 + 0x1c) = uVar23;
              uVar31 = *(ushort *)((long)puVar12 + 0x16);
              uVar27 = (uint)uVar31;
              local_e0 = plVar28;
              if ((uVar37 & 0x20) != 0) {
                local_e8 = *(long **)((puVar12[7] - 0x10) +
                                     (ulong)*(ushort *)((long)puVar12 + 0x2c) * 8);
                if ((uVar37 & 2) != 0) {
                  uVar34 = (uint)(short)uVar31;
                  if (local_e8 != (long *)0x0) goto LAB_00442010;
                  if ((short)*(ushort *)(plVar28 + 2) < 1) {
                    uVar27 = uVar27 + *(ushort *)(plVar28 + 2);
                    uVar34 = uVar34 - 1;
                  }
                  else {
                    if ((*(byte *)((long)plVar28 + 0x12) & 0x80) == 0) {
                      uVar34 = uVar34 - 1;
                      goto LAB_00441ed2;
                    }
                    uVar34 = uVar34 - 1;
                  }
                  goto LAB_00441b20;
                }
                goto LAB_00441826;
              }
              local_e8 = (long *)0x0;
              if ((uVar37 & 2) == 0) goto LAB_00441826;
              uVar34 = (int)(short)uVar31 - 1;
              if ((short)*(ushort *)(plVar28 + 2) < 1) {
                uVar27 = uVar27 + *(ushort *)(plVar28 + 2);
              }
              else if ((*(byte *)((long)plVar28 + 0x12) & 0x80) == 0) {
LAB_00441ed2:
                uVar27 = uVar27 - 0x14;
                local_e8 = (long *)0x0;
              }
            }
            else {
              *(uint *)(puVar12 + 5) = (uint)puVar12[5] | 0x22;
              uVar23 = whereRangeVectorLen(plVar10,uVar9,param_3,uVar32);
              *(undefined2 *)((long)puVar12 + 0x1a) = uVar23;
              uVar31 = *(ushort *)((long)plVar28 + 0x12);
              uVar38 = uVar31 & 0x100;
              local_e8 = plVar28;
              if ((uVar31 & 0x100) != 0) {
                iVar26 = whereLoopResize(lVar11,puVar12,*(ushort *)((long)puVar12 + 0x2c) + 1);
                if (iVar26 == 0) {
                  uVar38 = *(ushort *)((long)puVar12 + 0x2c);
                  local_e0 = plVar28 + 7;
                  *(ushort *)((long)puVar12 + 0x2c) = uVar38 + 1;
                  *(long **)(puVar12[7] + (ulong)uVar38 * 8) = local_e0;
                  uVar30 = puVar12[5];
                  *(undefined2 *)((long)puVar12 + 0x1c) = 1;
                  uVar37 = (uint)uVar30 | 0x10;
                  *(uint *)(puVar12 + 5) = uVar37;
                  if (((uint)uVar30 & 2) == 0) {
                    uVar38 = 0;
                    goto LAB_00441822;
                  }
                  uVar34 = (uint)*(short *)((long)puVar12 + 0x16);
                  uVar27 = uVar34;
LAB_00442010:
                  if (0 < (short)*(ushort *)(local_e8 + 2)) {
                    uVar38 = *(ushort *)((long)local_e8 + 0x12) & 0x80;
                    if ((*(ushort *)((long)local_e8 + 0x12) & 0x80) == 0) {
                      uVar27 = uVar27 - 0x14;
                      goto LAB_00441efd;
                    }
                    uVar38 = 0;
                    goto LAB_00441acf;
                  }
                  uVar27 = uVar27 + *(ushort *)(local_e8 + 2);
                  uVar38 = 0;
                  goto LAB_00441c3e;
                }
                goto LAB_00441cc6;
              }
              uVar37 = (uint)puVar12[5];
              if ((uVar37 & 2) == 0) {
                uVar31 = *(ushort *)((long)puVar12 + 0x16);
                local_e0 = (long *)0x0;
                goto LAB_00441826;
              }
              uVar35 = (uint)*(short *)((long)puVar12 + 0x16);
              if ((short)*(ushort *)(plVar28 + 2) < 1) {
                uVar27 = uVar35 + *(ushort *)(plVar28 + 2);
                uVar34 = uVar35 - 1;
                local_e0 = (long *)0x0;
                goto LAB_00441b20;
              }
              if ((uVar31 & 0x80) == 0) {
                uVar27 = uVar35 - 0x14;
                uVar34 = uVar35 - 1;
                local_e0 = (long *)0x0;
                goto LAB_00441b20;
              }
LAB_00442112:
              local_e0 = (long *)0x0;
              uVar34 = uVar35 - 1;
              uVar27 = uVar35;
            }
LAB_00441b20:
            sVar36 = 10;
            if (9 < (short)uVar27) {
              sVar36 = (short)uVar27;
            }
            uVar27 = (int)sVar36;
            if ((int)uVar34 < (int)sVar36) {
              uVar27 = uVar34;
            }
            sVar36 = (short)uVar27;
          }
          else {
            lVar15 = *plVar28;
            if ((*(byte *)(lVar15 + 5) & 8) == 0) {
              if ((*(int **)(lVar15 + 0x20) != (int *)0x0) && (**(int **)(lVar15 + 0x20) != 0)) {
                sVar36 = sqlite3LogEst();
                iVar26 = (int)sVar36;
                goto LAB_00441c10;
              }
              if ((*(char *)(param_3 + 99) < '\0') && (bVar16)) {
                iVar26 = 0;
                sVar36 = *(short *)(*(long *)(param_3 + 0x10) + lVar17);
                sVar24 = 0;
                goto LAB_00441f32;
              }
              uVar37 = (uint)puVar12[5];
              uVar38 = 0;
            }
            else {
              if (uVar31 < 2) {
                if ((-1 < *(char *)(param_3 + 99)) || (!bVar16)) {
                  uVar37 = (uint)puVar12[5];
                  uVar38 = 0x2e;
                  goto LAB_00441810;
                }
                iVar26 = 0x2e;
                sVar36 = *(short *)(*(long *)(param_3 + 0x10) + lVar17);
                sVar24 = 0x16;
LAB_00441f32:
                uVar38 = (ushort)iVar26;
                if ((short)((sVar36 + 10 + (sVar24 - local_ba)) - uVar38) < 0) {
                  if ((1 < param_4) || ((*(byte *)(lVar11 + 0x5e) & 2) != 0)) goto LAB_00441970;
                  uVar37 = (uint)puVar12[5] | 0x100000;
                  goto LAB_00441810;
                }
              }
              else {
                iVar33 = 0x2e;
                iVar26 = 0x2e;
                plVar1 = plVar29 + (ulong)(uVar31 - 2) + 1;
                do {
                  if (((long *)*plVar29 != (long *)0x0) &&
                     (iVar26 = iVar33, *(long *)*plVar29 == lVar15)) {
                    iVar33 = 0;
                    iVar26 = 0;
                  }
                  plVar29 = plVar29 + 1;
                } while (plVar29 != plVar1);
LAB_00441c10:
                if ((*(char *)(param_3 + 99) < '\0') && (bVar16)) {
                  sVar36 = *(short *)(*(long *)(param_3 + 0x10) + lVar17);
                  sVar24 = 0;
                  if (10 < iVar26) {
                    uVar30 = (ulong)iVar26;
                    lVar15 = 0x3f;
                    if (uVar30 != 0) {
                      for (; uVar30 >> lVar15 == 0; lVar15 = lVar15 + -1) {
                      }
                    }
                    iVar33 = (int)lVar15 + -3;
                    sVar24 = *(short *)(a_58 + (ulong)((uint)(uVar30 >> ((byte)iVar33 & 0x3f)) & 7)
                                               * 2) + -3 + ((ushort)iVar33 & 0xff) * 10;
                  }
                  goto LAB_00441f32;
                }
              }
              uVar38 = (ushort)iVar26;
              uVar37 = (uint)puVar12[5];
            }
LAB_00441810:
            *(uint *)(puVar12 + 5) = uVar37 | 4;
            uVar37 = uVar37 | 4;
LAB_00441818:
            if ((uVar37 & 2) != 0) {
LAB_00441a90:
              uVar34 = (uint)*(short *)((long)puVar12 + 0x16);
              uVar27 = uVar34;
              if (local_e8 == (long *)0x0) {
                if (local_e0 != (long *)0x0) {
                  if ((short)*(ushort *)(local_e0 + 2) < 1) {
                    uVar27 = uVar34 + *(ushort *)(local_e0 + 2);
                    uVar34 = uVar34 - 1;
                  }
                  else {
                    if ((*(byte *)((long)local_e0 + 0x12) & 0x80) != 0) goto LAB_00441f70;
                    uVar27 = uVar34 - 0x14;
                    uVar34 = uVar34 - 1;
                  }
                }
              }
              else if ((short)*(ushort *)(local_e8 + 2) < 1) {
                uVar27 = uVar34 + *(ushort *)(local_e8 + 2);
                if (local_e0 == (long *)0x0) {
LAB_00441f70:
                  uVar34 = uVar34 - 1;
                }
                else {
LAB_00441c3e:
                  if (0 < (short)*(ushort *)(local_e0 + 2)) goto LAB_00441ae1;
                  uVar34 = uVar34 - 2;
                  uVar27 = uVar27 + *(ushort *)(local_e0 + 2);
                }
              }
              else {
                if ((*(byte *)((long)local_e8 + 0x12) & 0x80) == 0) {
                  uVar27 = uVar34 - 0x14;
                  if (local_e0 == (long *)0x0) goto LAB_00441f70;
LAB_00441efd:
                  if (0 < (short)*(ushort *)(local_e0 + 2)) goto LAB_00441ae1;
                  uVar27 = *(ushort *)(local_e0 + 2) + uVar27;
                }
                else {
                  uVar35 = uVar34;
                  if (local_e0 == (long *)0x0) goto LAB_00442112;
LAB_00441acf:
                  if ((short)*(ushort *)(local_e0 + 2) < 1) {
                    uVar27 = uVar27 + *(ushort *)(local_e0 + 2);
                  }
                  else {
LAB_00441ae1:
                    if ((*(byte *)((long)local_e0 + 0x12) & 0x80) == 0) {
                      uVar27 = uVar27 - 0x14;
                      sVar36 = (short)local_e8[2];
                    }
                    else {
                      sVar36 = (short)local_e8[2];
                    }
                    if (0 < sVar36) {
                      uVar34 = uVar34 - 2;
                      if (0 < (short)local_e0[2]) {
                        uVar27 = uVar27 - 0x14;
                      }
                      goto LAB_00441b20;
                    }
                  }
                }
                uVar34 = uVar34 - 2;
              }
              goto LAB_00441b20;
            }
LAB_00441822:
            uVar31 = *(ushort *)((long)puVar12 + 0x16);
LAB_00441826:
            lVar15 = plVar28[2];
            uVar21 = (short)puVar12[3] + 1;
            *(ushort *)(puVar12 + 3) = uVar21;
            if (((short)lVar15 < 1) && (-1 < *(short *)(*(long *)(param_3 + 8) + lVar17))) {
              sVar36 = ((short)lVar15 + uVar31) - uVar38;
            }
            else {
              sVar36 = (uVar31 + *(short *)(*(long *)(param_3 + 0x10) + (ulong)uVar21 * 2)) -
                       *(short *)(*(long *)(param_3 + 0x10) + -2 + (ulong)uVar21 * 2);
              if ((uVar5 & 0x100) != 0) {
                sVar36 = sVar36 + 10;
              }
            }
          }
          iVar26 = *(short *)(param_3 + 0x5c) * 0xf;
          iVar33 = (int)*(short *)(*(long *)(param_2 + 0x20) + 0x3c);
          sVar24 = sVar36;
          sVar22 = sqlite3LogEstAdd((int)local_ba,
                                    (int)(short)(sVar36 + 1 + (short)(iVar26 / iVar33)),
                                    (long)iVar26 % (long)iVar33 & 0xffffffff);
          if ((uVar37 & 0x140) == 0) {
            sVar22 = sqlite3LogEstAdd((int)sVar22,(int)(short)(sVar24 + 0x10));
          }
          sVar18 = uVar38 + param_4;
          *(short *)((long)puVar12 + 0x14) = sVar22 + sVar18;
          lVar15 = param_1[1];
          *(short *)((long)puVar12 + 0x16) = sVar24 + sVar18;
          whereLoopOutputAdjust_isra_0
                    (*(undefined4 *)(lVar15 + 0x14),*(undefined8 *)(lVar15 + 0x20),puVar12,
                     (int)sVar4);
          iVar26 = whereLoopInsert(param_1,puVar12);
          if ((puVar12[5] & 2) != 0) {
            sVar36 = sVar3;
          }
          *(short *)((long)puVar12 + 0x16) = sVar36;
          if ((((puVar12[5] & 0x10) == 0) && ((ushort)puVar12[3] < *(ushort *)(param_3 + 0x60))) &&
             (((ushort)puVar12[3] < *(ushort *)(param_3 + 0x5e) ||
              ((*(byte *)(param_3 + 99) & 3) != 2)))) {
            whereLoopAddBtreeIndex(param_1,param_2,param_3,(int)sVar18);
          }
          bVar40 = iVar26 == 0;
          *(short *)((long)puVar12 + 0x16) = sVar3;
        }
        plVar28 = (long *)whereScanNext(local_b8);
      } while ((plVar28 != (long *)0x0) && (bVar40));
    }
    *(uint *)((long)puVar12 + 0x2c) = uVar7;
    *puVar12 = uVar39;
    *(undefined4 *)(puVar12 + 5) = uVar6;
    *(undefined8 *)((long)puVar12 + 0x16) = uVar13;
    local_114 = (short)uVar19;
    local_d4 = (short)(uVar7 >> 0x10);
    if (((local_d4 != local_114) ||
        ((((uint)*(ushort *)(param_3 + 0x5e) <= uVar32 + 1 || (uVar25 != uVar7 >> 0x10)) ||
         ((*(byte *)(param_3 + 99) & 0xc0) != 0x80)))) || ((*(byte *)(lVar11 + 0x5d) & 0x40) != 0))
    goto LAB_004419ca;
    uVar39 = (ulong)(uVar7 >> 0x10);
    if (*(short *)(*(long *)(param_3 + 0x10) + 2 + uVar39 * 2) < 0x2a) goto LAB_004419ca;
    iVar26 = whereLoopResize(lVar11,puVar12,uVar25 + 1);
    if (iVar26 == 0) {
      *(short *)(puVar12 + 3) = (short)puVar12[3] + 1;
      uVar5 = (ushort)*(undefined4 *)((long)puVar12 + 0x2c);
      *(uint *)((long)puVar12 + 0x2c) =
           CONCAT22((short)((uint)*(undefined4 *)((long)puVar12 + 0x2c) >> 0x10) + 1,uVar5 + 1);
      *(undefined8 *)(puVar12[7] + (ulong)uVar5 * 8) = 0;
      lVar11 = *(long *)(param_3 + 0x10);
      *(uint *)(puVar12 + 5) = (uint)puVar12[5] | 0x8000;
      sVar4 = *(short *)(lVar11 + uVar39 * 2);
      sVar36 = *(short *)(lVar11 + (uVar39 + 1) * 2);
      *(short *)((long)puVar12 + 0x16) = *(short *)((long)puVar12 + 0x16) + (sVar36 - sVar4);
      whereLoopAddBtreeIndex(param_1,param_2,param_3,(int)(short)((sVar4 + 5 + param_4) - sVar36));
      *(short *)((long)puVar12 + 0x16) = sVar3;
      *(short *)(puVar12 + 3) = local_d4;
      *(short *)((long)puVar12 + 0x2e) = local_d4;
      *(undefined4 *)(puVar12 + 5) = uVar6;
      iVar26 = 0;
      goto LAB_004419ca;
    }
  }
  iVar26 = 7;
LAB_004419ca:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar26;
}

