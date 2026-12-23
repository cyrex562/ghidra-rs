
ulonglong FUN_1400a5b50(longlong *param_1,ulonglong param_2,ulonglong param_3)

{
  longlong lVar1;
  short sVar2;
  ushort uVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong *puVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong *puVar11;
  ulonglong *puVar12;
  ulonglong uVar13;
  ulonglong *puVar14;
  short sVar15;
  short sVar16;
  int iVar17;
  ulonglong uVar18;
  ushort uVar19;
  ulonglong uVar20;
  undefined8 *puVar21;
  bool bVar22;
  undefined8 local_3d0;
  undefined8 *local_3c8;
  undefined1 local_3c0;
  undefined4 local_3bc;
  ulonglong local_3b0;
  ulonglong local_1e0;
  undefined8 local_1d8;
  ulonglong local_1b0 [2];
  short asStack_1a0 [20];
  ulonglong local_178 [2];
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined8 uStack_150;
  undefined8 local_148;
  longlong local_138;
  undefined8 *puStack_130;
  undefined8 local_128;
  longlong lStack_120;
  ulonglong *local_118;
  longlong lStack_110;
  ulonglong local_100;
  ulonglong local_f8;
  ulonglong local_f0;
  ulonglong local_e8;
  ulonglong local_e0;
  ulonglong local_d8;
  longlong local_d0;
  ulonglong local_c8;
  undefined8 *local_c0;
  ulonglong *local_b8;
  longlong *local_b0;
  ulonglong local_a8;
  ulonglong local_a0;
  int local_94;
  ulonglong local_90;
  ulonglong local_88;
  uint local_7c;
  ulonglong *local_78;
  int local_6c;
  
  local_a0 = param_3;
  local_90 = param_2;
  local_c0 = (undefined8 *)param_1[1];
  local_b0 = param_1;
  puVar11 = (ulonglong *)param_1[3];
  local_88 = local_c0[4];
  local_158 = 0;
  uStack_150 = 0;
  local_168 = 0;
  uStack_160 = 0;
  local_178[0]._0_2_ = 0;
  local_178[0]._2_6_ = 0;
  local_178[1] = 0;
  local_148 = 0;
  if ((longlong)*(int *)((longlong)local_c0 + 0x14) < 1) {
    uVar6 = 0;
  }
  else {
    local_c8 = (longlong)*(int *)((longlong)local_c0 + 0x14) * 0x38 + local_88;
    lVar9 = (ulonglong)(byte)puVar11[2] * 0x70;
    local_d0 = *(longlong *)(*param_1 + 8) + lVar9 + 8;
    local_94 = *(int *)(*(longlong *)(*param_1 + 8) + 0x4c + lVar9);
    local_b8 = puVar11 + 3;
    uVar20 = 0;
    uVar10 = 0;
    local_78 = puVar11;
    do {
      if ((*(byte *)(local_88 + 0x15) & 2) == 0) {
        uVar6 = 0;
      }
      else {
        lVar9 = *(longlong *)(local_88 + 0x20);
        if ((*(ulonglong *)(lVar9 + 0x1e8) & puVar11[1]) == 0) {
          uVar6 = 0;
        }
        else {
          local_d8 = (longlong)*(int *)(lVar9 + 0x14) * 0x38 + *(longlong *)(lVar9 + 0x20);
          lStack_120 = local_b0[3];
          lStack_110 = local_b0[5];
          local_138 = *local_b0;
          puStack_130 = (undefined8 *)local_b0[1];
          local_128 = 0;
          local_118 = local_1b0;
          uVar6 = *(ulonglong *)(lVar9 + 0x20);
          uVar4 = 0;
          if (uVar6 < local_d8) {
            uVar4 = 0;
            local_6c = 1;
            do {
              if ((*(byte *)(uVar6 + 0x15) & 4) == 0) {
                if (*(int *)(uVar6 + 0x1c) == local_94) {
                  local_3d0 = *local_c0;
                  local_3c8 = local_c0;
                  local_3c0 = 0x2c;
                  local_3bc = 1;
                  puStack_130 = &local_3d0;
                  local_3b0 = uVar6;
                  goto LAB_1400a5d34;
                }
              }
              else {
                puStack_130 = *(undefined8 **)(uVar6 + 0x20);
LAB_1400a5d34:
                local_1b0[0]._0_2_ = 0;
                local_a8 = uVar6;
                if (*(char *)(*(longlong *)(local_d0 + 0x20) + 0x3f) == '\x01') {
                  uVar4 = FUN_1400a4900(&local_138,local_90,local_a0);
                }
                else {
                  uVar4 = FUN_1400a5120(&local_138,local_90);
                }
                if (uVar4 == 0) {
                  uVar6 = FUN_1400a5b50(&local_138,local_90,local_a0);
                  uVar4 = (uint)uVar6;
                }
                uVar19 = (ushort)local_1b0[0];
                uVar6 = (ulonglong)(ushort)local_1b0[0];
                if (uVar6 == 0) {
                  puVar11 = local_78;
                  uVar20 = 0;
                  break;
                }
                local_7c = uVar4;
                if (local_6c == 0) {
                  FUN_1400d2d90(&local_1e0,local_178 + 1,
                                (ulonglong)(uint)((int)(uVar10 & 0xffff) << 4));
                  local_6c = 0;
                  uVar20 = 0;
                  local_e0 = uVar10 & 0xffff;
                  if ((short)uVar10 != 0) {
                    uVar20 = 0;
                    uVar10 = 0;
                    local_f0 = uVar6;
                    do {
                      local_e8 = uVar10;
                      uVar13 = 0;
                      do {
                        puVar11 = local_178 + 1;
                        sVar15 = *(short *)(&local_1d8 + uVar10 * 2);
                        sVar16 = asStack_1a0[uVar13 * 8];
                        iVar5 = (int)sVar15;
                        iVar17 = (int)sVar16;
                        if (sVar15 < sVar16) {
                          if (iVar5 + 0x31 < iVar17) {
                            sVar15 = sVar16;
                          }
                          else if (iVar5 + 0x1f < iVar17) {
                            sVar15 = sVar16 + 1;
                          }
                          else {
                            sVar15 = (ushort)(byte)(&DAT_140105ab0)[iVar17 - iVar5] + sVar16;
                          }
                        }
                        else if (iVar5 <= iVar17 + 0x31) {
                          if (iVar17 + 0x1f < iVar5) {
                            sVar15 = sVar15 + 1;
                          }
                          else {
                            sVar15 = (ushort)(byte)(&DAT_140105ab0)[iVar5 - iVar17] + sVar15;
                          }
                        }
                        sVar16 = *(short *)((longlong)&local_1d8 + (uVar10 * 8 + 1) * 2);
                        sVar2 = asStack_1a0[uVar13 * 8 + 1];
                        iVar5 = (int)sVar16;
                        iVar17 = (int)sVar2;
                        if (sVar16 < sVar2) {
                          if (iVar5 + 0x31 < iVar17) {
                            sVar16 = sVar2;
                          }
                          else if (iVar5 + 0x1f < iVar17) {
                            sVar16 = sVar2 + 1;
                          }
                          else {
                            sVar16 = (ushort)(byte)(&DAT_140105ab0)[iVar17 - iVar5] + sVar2;
                          }
                        }
                        else if (iVar5 <= iVar17 + 0x31) {
                          if (iVar17 + 0x1f < iVar5) {
                            sVar16 = sVar16 + 1;
                          }
                          else {
                            sVar16 = (ushort)(byte)(&DAT_140105ab0)[iVar5 - iVar17] + sVar16;
                          }
                        }
                        uVar18 = local_1b0[uVar13 * 2 + 1] | (&local_1d8)[uVar10 * 2 + -1];
                        uVar19 = (ushort)uVar20;
                        if (uVar19 == 0) {
LAB_1400a6047:
                          uVar7 = (ulonglong)(((uint)uVar20 & 0xffff) << 4);
                          *(short *)((longlong)local_178 + uVar7 + 0x12) = sVar16;
                          uVar20 = (ulonglong)((uint)uVar20 + 1);
                          puVar12 = (ulonglong *)((longlong)puVar11 + uVar7);
LAB_1400a605f:
                          *puVar12 = uVar18;
                          *(short *)(puVar12 + 1) = sVar15;
                          if (sVar16 < *(short *)((longlong)puVar12 + 10)) {
                            *(short *)((longlong)puVar12 + 10) = sVar16;
                          }
                        }
                        else {
                          uVar7 = uVar20;
                          puVar12 = puVar11;
                          do {
                            if (sVar15 <= (short)puVar12[1]) {
                              if ((uVar18 & ~*puVar12) == 0) goto LAB_1400a605f;
                            }
                            if (((short)puVar12[1] <= sVar15) && ((*puVar12 & ~uVar18) == 0))
                            goto LAB_1400a5eb0;
                            puVar12 = puVar12 + 2;
                            uVar3 = (short)uVar7 - 1;
                            uVar7 = (ulonglong)uVar3;
                          } while (uVar3 != 0);
                          if (uVar19 < 3) goto LAB_1400a6047;
                          local_f8 = uVar20 & 0xffff;
                          uVar6 = (ulonglong)((uint)(local_f8 - 1) & 3);
                          local_100 = uVar20;
                          lVar9 = 1;
                          if ((ushort)(uVar19 - 2) < 3) {
LAB_1400a618c:
                            puVar12 = local_178 + lVar9 * 2 + 1;
                            do {
                              puVar14 = puVar11;
                              bVar22 = (short)puVar12[1] < (short)puVar14[1];
                              puVar11 = puVar12;
                              if ((short)puVar14[1] <= (short)puVar12[1]) {
                                puVar11 = puVar14;
                              }
                              puVar12 = puVar12 + 2;
                              uVar6 = uVar6 - 1;
                            } while (uVar6 != 0);
                          }
                          else {
                            puVar12 = local_178;
                            do {
                              if ((short)puVar12[4] < (short)puVar11[1]) {
                                puVar11 = puVar12 + 3;
                              }
                              if ((short)puVar12[6] < (short)puVar11[1]) {
                                puVar11 = puVar12 + 5;
                                puVar14 = puVar12 + 6;
                              }
                              else {
                                puVar14 = puVar11 + 1;
                              }
                              if ((short)puVar12[8] < (short)*puVar14) {
                                puVar14 = puVar12 + 7;
                                puVar8 = puVar12 + 8;
                              }
                              else {
                                puVar8 = puVar11 + 1;
                                puVar14 = puVar11;
                              }
                              bVar22 = (short)puVar12[10] < (short)*puVar8;
                              if ((short)puVar12[10] < (short)*puVar8) {
                                puVar11 = puVar12 + 9;
                              }
                              else {
                                puVar11 = puVar14;
                              }
                              lVar1 = lVar9 - (local_f8 - 1 & 0xfffffffffffffffc);
                              lVar9 = lVar9 + 4;
                              puVar12 = puVar12 + 8;
                            } while (lVar1 != -3);
                            if (uVar6 != 0) goto LAB_1400a618c;
                          }
                          puVar8 = (ulonglong *)
                                   ((longlong)local_178 + (ulonglong)(uint)((int)local_f8 << 4));
                          if (!bVar22) {
                            puVar8 = puVar14 + 1;
                          }
                          puVar12 = puVar11;
                          uVar6 = local_f0;
                          if (sVar15 < (short)*puVar8) goto LAB_1400a605f;
                        }
LAB_1400a5eb0:
                        uVar13 = uVar13 + 1;
                      } while (uVar13 != uVar6);
                      local_178[0]._0_2_ = (short)uVar20;
                      uVar10 = local_e8 + 1;
                    } while (uVar10 != local_e0);
                  }
                  uVar10 = uVar20;
                }
                else {
                  FUN_1400d2d90(local_178 + 1,local_1b0 + 1,(ulonglong)(ushort)local_1b0[0] << 4);
                  local_6c = 0;
                  uVar10 = (ulonglong)uVar19;
                }
                puVar11 = local_78;
                uVar6 = local_a8;
                uVar20 = uVar10;
                uVar4 = local_7c;
              }
              uVar6 = uVar6 + 0x38;
            } while (uVar6 < local_d8);
          }
          uVar10 = uVar20;
          *(undefined2 *)((longlong)puVar11 + 0x2c) = 1;
          uVar6 = (ulonglong)uVar4;
          *(ulonglong *)puVar11[7] = local_88;
          *(undefined4 *)(puVar11 + 5) = 0x2000;
          *(undefined2 *)((longlong)puVar11 + 0x12) = 0;
          *(undefined1 *)((longlong)puVar11 + 0x11) = 0;
          *local_b8 = 0;
          local_b8[1] = 0;
          uVar20 = uVar10;
          if ((uVar4 != 0) || ((short)uVar10 == 0)) goto LAB_1400a62b4;
          uVar13 = 1;
          puVar21 = &local_168;
          do {
            *(uint *)((longlong)puVar11 + 0x14) =
                 CONCAT22((short)((ulonglong)*puVar21 >> 0x10),(short)*puVar21 + 1);
            *puVar11 = puVar21[-1];
            uVar6 = FUN_1400a6b60(local_b0,puVar11);
            puVar11 = local_78;
            if ((int)uVar6 != 0) break;
            puVar21 = puVar21 + 2;
            bVar22 = uVar13 < (uVar10 & 0xffff);
            uVar13 = uVar13 + 1;
          } while (bVar22);
        }
      }
LAB_1400a62b4:
    } while (((int)uVar6 == 0) && (local_88 = local_88 + 0x38, local_88 < local_c8));
  }
  return uVar6;
}

