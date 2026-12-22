
int whereLoopAddOr(long *param_1,undefined8 param_2,undefined8 param_3)

{
  byte bVar1;
  short sVar2;
  short sVar3;
  int iVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  long lVar7;
  long lVar8;
  ulong uVar9;
  bool bVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined2 uVar13;
  short sVar14;
  short sVar15;
  int iVar16;
  ulong uVar17;
  ulong uVar18;
  undefined1 *puVar19;
  ulong uVar20;
  ushort *puVar21;
  ushort uVar22;
  ulong uVar23;
  int iVar24;
  long in_FS_OFFSET;
  long local_318;
  undefined8 *puStack_310;
  undefined8 local_308;
  long lStack_300;
  ushort *local_2f8;
  long lStack_2f0;
  undefined1 local_2e8 [16];
  undefined1 local_2d8 [16];
  undefined1 local_2c8 [16];
  undefined8 local_2b8;
  ushort local_2a8 [4];
  undefined1 local_2a0 [56];
  undefined1 local_268 [8];
  ulong local_260;
  short local_258 [24];
  undefined8 local_228;
  undefined8 *puStack_220;
  undefined1 local_218;
  undefined4 local_214;
  ulong local_208;
  long local_40;
  
  puVar5 = (undefined8 *)param_1[1];
  puVar6 = (undefined8 *)param_1[3];
  uVar20 = puVar5[4];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_2e8 = (undefined1  [16])0x0;
  local_2b8 = 0;
  uVar17 = (long)*(int *)((long)puVar5 + 0x14) * 0x38 + uVar20;
  local_2d8 = (undefined1  [16])0x0;
  local_2c8 = (undefined1  [16])0x0;
  if (uVar20 < uVar17) {
    lVar7 = *(long *)(*param_1 + 8);
    bVar1 = *(byte *)(puVar6 + 2);
    iVar4 = *(int *)(lVar7 + 0x48 + (ulong)bVar1 * 0x70);
    do {
      if (((*(byte *)(uVar20 + 0x15) & 2) != 0) &&
         (lVar8 = *(long *)(uVar20 + 0x20), (*(ulong *)(lVar8 + 0x1e8) & puVar6[1]) != 0)) {
        local_318 = *param_1;
        puStack_310 = (undefined8 *)param_1[1];
        uVar23 = *(ulong *)(lVar8 + 0x20);
        lStack_300 = param_1[3];
        lStack_2f0 = param_1[5];
        local_308 = 0;
        uVar18 = (long)*(int *)(lVar8 + 0x14) * 0x38 + uVar23;
        local_2f8 = local_2a8;
        if (uVar23 < uVar18) {
          iVar16 = 0;
          bVar10 = true;
          do {
            if ((*(byte *)(uVar23 + 0x15) & 4) == 0) {
              if (*(int *)(uVar23 + 0x1c) == iVar4) {
                local_228 = *puVar5;
                local_218 = 0x2c;
                local_214 = 1;
                puStack_310 = &local_228;
                puStack_220 = puVar5;
                local_208 = uVar23;
                goto LAB_00442d84;
              }
            }
            else {
              puStack_310 = *(undefined8 **)(uVar23 + 0x20);
LAB_00442d84:
              local_2a8[0] = 0;
              if (*(char *)(*(long *)(lVar7 + (ulong)bVar1 * 0x70 + 0x28) + 0x3f) == '\x01') {
                iVar16 = whereLoopAddVirtual(&local_318,param_2,param_3);
              }
              else {
                iVar16 = whereLoopAddBtree(&local_318,param_2);
              }
              uVar22 = local_2a8[0];
              if (iVar16 == 0) {
                iVar16 = whereLoopAddOr(&local_318,param_2,param_3);
                uVar22 = local_2a8[0];
              }
              local_2a8[0] = uVar22;
              if (uVar22 == 0) {
                auVar11._14_2_ = 0;
                auVar11._0_14_ = local_2e8._2_14_;
                local_2e8 = auVar11 << 0x10;
                goto LAB_0044306a;
              }
              if (bVar10) {
                local_2e8._0_2_ = uVar22;
                __memcpy_chk(local_2e8 + 8,local_2a0,(ulong)uVar22 << 4,0x30);
              }
              else {
                uVar13 = local_2e8._0_2_;
                __memcpy_chk(&local_260,local_2e8 + 8,(ulong)(ushort)local_2e8._0_2_ << 4,0x30);
                auVar12._14_2_ = 0;
                auVar12._0_14_ = local_2e8._2_14_;
                local_2e8 = auVar12 << 0x10;
                if (uVar13 != 0) {
                  puVar19 = local_268;
                  while( true ) {
                    if (uVar22 != 0) {
                      sVar2 = *(short *)(puVar19 + 0x12);
                      sVar3 = *(short *)(puVar19 + 0x10);
                      iVar24 = 0;
                      uVar9 = *(ulong *)(puVar19 + 8);
                      puVar21 = local_2a8;
                      do {
                        iVar24 = iVar24 + 1;
                        sVar14 = sqlite3LogEstAdd((int)sVar2,(int)(short)puVar21[9]);
                        sVar15 = sqlite3LogEstAdd((int)sVar3,(int)(short)puVar21[8]);
                        whereOrInsert_isra_0
                                  (local_2e8,*(ulong *)(puVar21 + 4) | uVar9,(int)sVar15,(int)sVar14
                                  );
                        puVar21 = puVar21 + 8;
                      } while (iVar24 < (int)(uint)local_2a8[0]);
                    }
                    if (local_268 + (ulong)((ushort)uVar13 - 1) * 0x10 == puVar19) break;
                    puVar19 = puVar19 + 0x10;
                    uVar22 = local_2a8[0];
                  }
                }
              }
              bVar10 = false;
            }
            uVar23 = uVar23 + 0x38;
          } while (uVar23 < uVar18);
LAB_0044306a:
          *(undefined2 *)((long)puVar6 + 0x2c) = 1;
          *(ulong *)puVar6[7] = uVar20;
          *(undefined4 *)(puVar6 + 5) = 0x2000;
          *(undefined2 *)((long)puVar6 + 0x12) = 0;
          *(undefined1 *)((long)puVar6 + 0x11) = 0;
          *(undefined1 (*) [16])(puVar6 + 3) = (undefined1  [16])0x0;
          if (iVar16 != 0) goto LAB_00442cc0;
        }
        else {
          *(undefined2 *)((long)puVar6 + 0x2c) = 1;
          *(ulong *)puVar6[7] = uVar20;
          *(undefined4 *)(puVar6 + 5) = 0x2000;
          *(undefined2 *)((long)puVar6 + 0x12) = 0;
          *(undefined1 *)((long)puVar6 + 0x11) = 0;
          *(undefined1 (*) [16])(puVar6 + 3) = (undefined1  [16])0x0;
        }
        uVar23 = (ulong)(ushort)local_2e8._0_2_;
        puVar19 = local_2e8;
        while (puVar19 != local_2e8 + uVar23 * 0x10) {
          *(uint *)((long)puVar6 + 0x14) =
               CONCAT22(*(undefined2 *)(puVar19 + 0x12),*(short *)(puVar19 + 0x10) + 1);
          *puVar6 = *(undefined8 *)(puVar19 + 8);
          iVar16 = whereLoopInsert(param_1,puVar6);
          puVar19 = puVar19 + 0x10;
          if (iVar16 != 0) goto LAB_00442cc0;
        }
      }
      uVar20 = uVar20 + 0x38;
    } while (uVar20 < uVar17);
  }
  iVar16 = 0;
LAB_00442cc0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar16;
}

