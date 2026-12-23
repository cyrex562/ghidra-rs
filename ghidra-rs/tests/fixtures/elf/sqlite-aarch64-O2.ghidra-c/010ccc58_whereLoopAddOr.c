
/* WARNING: Removing unreachable block (ram,0x010cd094) */
/* WARNING: Type propagation algorithm not settling */

ulong whereLoopAddOr(long *param_1,undefined8 param_2,undefined8 param_3)

{
  ulong *puVar1;
  undefined8 *puVar2;
  int iVar3;
  short sVar4;
  uint uVar5;
  bool bVar6;
  int iVar7;
  ulong uVar8;
  long lVar9;
  ulong uVar10;
  ulong uVar11;
  undefined8 uVar12;
  long lVar13;
  ulong uVar14;
  short sVar15;
  ulong uVar16;
  short sVar17;
  int iVar18;
  ulong uVar19;
  ulong uVar20;
  int iVar21;
  ulong *puVar22;
  ulong *puVar23;
  ulong uVar24;
  ulong *puVar25;
  ulong uVar26;
  ulong uVar27;
  ulong uVar28;
  undefined2 *puVar29;
  undefined8 *puVar30;
  ulong uVar31;
  ulong local_328;
  short local_320 [20];
  ulong local_2f8 [2];
  short local_2e8 [20];
  ulong local_2c0 [2];
  undefined8 local_2b0;
  ulong uStack_2a8;
  undefined8 local_2a0;
  undefined8 uStack_298;
  undefined8 local_290;
  long local_280;
  undefined8 *puStack_278;
  undefined8 local_270;
  long lStack_268;
  ulong *local_260;
  long lStack_258;
  undefined8 local_250;
  undefined8 *puStack_248;
  undefined1 local_240;
  undefined4 local_23c;
  ulong local_230;
  
  puVar2 = (undefined8 *)param_1[1];
  puVar30 = (undefined8 *)param_1[3];
  uVar16 = puVar2[4];
  local_2c0[1] = 0;
  local_2c0[0]._0_2_ = 0;
  local_2c0[0]._2_6_ = 0;
  uStack_2a8 = 0;
  local_2b0 = 0;
  uStack_298 = 0;
  local_2a0 = 0;
  local_290 = 0;
  if (*(int *)((long)puVar2 + 0x14) < 1) {
    uVar8 = 0;
  }
  else {
    lVar13 = *(long *)(*param_1 + 8) + (ulong)*(byte *)(puVar30 + 2) * 0x70;
    uVar19 = uVar16 + (long)*(int *)((long)puVar2 + 0x14) * 0x38;
    uVar31 = 0;
    uVar27 = 0;
    iVar3 = *(int *)(lVar13 + 0x48);
    do {
      if (((*(ushort *)(uVar16 + 0x14) >> 9 & 1) == 0) ||
         (lVar9 = *(long *)(uVar16 + 0x20), (puVar30[1] & *(ulong *)(lVar9 + 0x1e8)) == 0)) {
        uVar8 = 0;
      }
      else {
        uVar8 = 0;
        uVar11 = *(long *)(lVar9 + 0x20) + (long)*(int *)(lVar9 + 0x14) * 0x38;
        lStack_268 = param_1[3];
        lStack_258 = param_1[5];
        uVar26 = *(ulong *)(lVar9 + 0x20);
        local_270 = 0;
        puStack_278 = (undefined8 *)param_1[1];
        local_280 = *param_1;
        local_260 = local_2f8;
        if (uVar26 < uVar11) {
          bVar6 = true;
          do {
            if ((*(ushort *)(uVar26 + 0x14) >> 10 & 1) == 0) {
              uVar28 = uVar27;
              if (*(int *)(uVar26 + 0x1c) == iVar3) {
                local_240 = 0x2c;
                local_250 = *puVar2;
                local_23c = 1;
                puStack_278 = &local_250;
                puStack_248 = puVar2;
                local_230 = uVar26;
                goto LAB_010ccde0;
              }
            }
            else {
              puStack_278 = *(undefined8 **)(uVar26 + 0x20);
LAB_010ccde0:
              local_2f8[0]._0_2_ = 0;
              if (*(char *)(*(long *)(lVar13 + 0x28) + 0x3f) == '\x01') {
                uVar8 = whereLoopAddVirtual(&local_280,param_2,param_3);
                iVar7 = (int)uVar8;
              }
              else {
                uVar8 = whereLoopAddBtree(&local_280,param_2);
                iVar7 = (int)uVar8;
              }
              if (iVar7 == 0) {
                uVar8 = whereLoopAddOr(&local_280,param_2,param_3);
              }
              uVar28 = (ulong)(ushort)local_2f8[0];
              if (uVar28 == 0) {
                uVar31 = 0;
                break;
              }
              uVar8 = uVar8 & 0xffffffff;
              if (bVar6) {
                memcpyFast((____u8)((ulong)local_2c0 | 8),(____const_u8)(local_2f8 + 1),uVar28 << 4)
                ;
                bVar6 = false;
                uVar31 = uVar28;
              }
              else {
                memcpyFast((____u8)&local_328,(____const_u8)((ulong)local_2c0 | 8),
                           (uVar27 & 0xffff) << 4);
                uVar31 = (ulong)((uint)uVar27 & 0xffff);
                if ((uVar27 & 0xffff) != 0) {
                  uVar31 = 0;
                  uVar10 = 0;
                  do {
                    uVar14 = 0;
                    do {
                      sVar15 = local_320[uVar10 * 8];
                      sVar17 = local_2e8[uVar14 * 8];
                      iVar21 = (int)sVar17;
                      iVar7 = (int)sVar15;
                      iVar18 = (int)sVar15;
                      if (sVar15 < iVar21) {
                        sVar15 = sVar17;
                        if ((int)sVar17 <= iVar7 + 0x31) {
                          if (iVar18 + 0x1f < (int)sVar17) {
                            sVar15 = sVar17 + 1;
                          }
                          else {
                            sVar15 = sVar17 + (ushort)(byte)sqlite3LogEstAdd_x[sVar17 - iVar18];
                          }
                        }
                      }
                      else if (iVar18 <= iVar21 + 0x31) {
                        if (sVar17 + 0x1f < iVar18) {
                          sVar15 = sVar15 + 1;
                        }
                        else {
                          sVar15 = sVar15 + (ushort)(byte)sqlite3LogEstAdd_x[sVar15 - iVar21];
                        }
                      }
                      sVar17 = local_320[uVar10 * 8 + 1];
                      sVar4 = local_2e8[uVar14 * 8 + 1];
                      iVar21 = (int)sVar4;
                      iVar7 = (int)sVar17;
                      iVar18 = (int)sVar17;
                      if (sVar17 < iVar21) {
                        sVar17 = sVar4;
                        if ((int)sVar4 <= iVar7 + 0x31) {
                          if (iVar18 + 0x1f < (int)sVar4) {
                            sVar17 = sVar4 + 1;
                          }
                          else {
                            sVar17 = sVar4 + (ushort)(byte)sqlite3LogEstAdd_x[sVar4 - iVar18];
                          }
                        }
                      }
                      else if (iVar18 <= iVar21 + 0x31) {
                        if (sVar4 + 0x1f < iVar18) {
                          sVar17 = sVar17 + 1;
                        }
                        else {
                          sVar17 = sVar17 + (ushort)(byte)sqlite3LogEstAdd_x[sVar17 - iVar21];
                        }
                      }
                      uVar20 = local_2f8[uVar14 * 2 + 1] | (&local_328)[uVar10 * 2];
                      if ((uVar31 & 0xffff) == 0) {
LAB_010cd010:
                        puVar22 = (ulong *)(((ulong)local_2c0 | 8) + (uVar31 & 0xffff) * 0x10);
                        uVar31 = (ulong)((uint)uVar31 + 1);
                        *(short *)((long)puVar22 + 10) = sVar17;
LAB_010cd020:
                        *puVar22 = uVar20;
                        *(short *)(puVar22 + 1) = sVar15;
                        if (sVar17 < *(short *)((long)puVar22 + 10)) {
                          *(short *)((long)puVar22 + 10) = sVar17;
                        }
                      }
                      else {
                        puVar22 = (ulong *)((ulong)local_2c0 | 8);
                        uVar24 = uVar31;
                        do {
                          if ((sVar15 <= (short)puVar22[1]) &&
                             ((uVar20 & (*puVar22 ^ 0xffffffffffffffff)) == 0)) goto LAB_010cd020;
                          if (((short)puVar22[1] <= sVar15) &&
                             ((*puVar22 & (uVar20 ^ 0xffffffffffffffff)) == 0)) goto LAB_010cceb4;
                          uVar5 = (int)uVar24 - 1;
                          uVar24 = (ulong)uVar5;
                          puVar22 = puVar22 + 2;
                        } while ((uVar5 & 0xffff) != 0);
                        if (((uint)uVar31 & 0xffff) < 3) goto LAB_010cd010;
                        puVar25 = &uStack_2a8;
                        lVar9 = (uVar31 & 0xffff) - 1;
                        puVar22 = (ulong *)((ulong)local_2c0 | 8);
                        do {
                          puVar23 = puVar22;
                          puVar1 = puVar25 + 1;
                          puVar22 = puVar25;
                          if ((short)puVar23[1] <= (short)*puVar1) {
                            puVar22 = puVar23;
                          }
                          lVar9 = lVar9 + -1;
                          puVar25 = puVar25 + 2;
                        } while (lVar9 != 0);
                        puVar25 = (ulong *)((long)local_2c0 + (uVar31 & 0xffff) * 8 * 2);
                        if ((short)puVar23[1] <= (short)*puVar1) {
                          puVar25 = puVar23 + 1;
                        }
                        if (sVar15 < (short)*puVar25) goto LAB_010cd020;
                      }
LAB_010cceb4:
                      uVar14 = uVar14 + 1;
                    } while (uVar14 != uVar28);
                    uVar10 = uVar10 + 1;
                    local_2c0[0]._0_2_ = (short)uVar31;
                  } while (uVar10 != (uVar27 & 0xffff));
                }
                uVar28 = uVar31;
                bVar6 = false;
                uVar31 = uVar28;
              }
            }
            uVar26 = uVar26 + 0x38;
            uVar27 = uVar28;
          } while (uVar26 < uVar11);
        }
        uVar27 = uVar31;
        *(undefined2 *)((long)puVar30 + 0x2c) = 1;
        *(undefined4 *)(puVar30 + 5) = 0x2000;
        *(ulong *)puVar30[7] = uVar16;
        *(undefined2 *)((long)puVar30 + 0x12) = 0;
        *(undefined1 *)((long)puVar30 + 0x11) = 0;
        puVar30[3] = 0;
        puVar30[4] = 0;
        if (((int)uVar8 == 0) && ((uVar27 & 0xffff) != 0)) {
          uVar31 = 1;
          puVar29 = (undefined2 *)((long)&local_2b0 + 2);
          do {
            sVar15 = puVar29[-1];
            uVar12 = *(undefined8 *)(puVar29 + -5);
            *(undefined2 *)((long)puVar30 + 0x16) = *puVar29;
            *(short *)((long)puVar30 + 0x14) = sVar15 + 1;
            *puVar30 = uVar12;
            uVar8 = whereLoopInsert(param_1,puVar30);
            if ((int)uVar8 != 0) break;
            bVar6 = uVar31 < (uVar27 & 0xffff);
            uVar31 = uVar31 + 1;
            puVar29 = puVar29 + 8;
          } while (bVar6);
        }
        uVar31 = uVar27;
        if ((int)uVar8 != 0) {
          return uVar8;
        }
      }
      uVar16 = uVar16 + 0x38;
    } while (uVar16 < uVar19);
  }
  return uVar8;
}

