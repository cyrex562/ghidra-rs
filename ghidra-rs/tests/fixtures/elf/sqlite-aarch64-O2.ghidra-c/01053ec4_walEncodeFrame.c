
void walEncodeFrame(long param_1,undefined4 param_2,undefined4 param_3,uint *param_4,uint *param_5)

{
  uint uVar1;
  uint uVar2;
  undefined4 uVar3;
  uint *puVar4;
  uint *puVar5;
  int iVar6;
  int iVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  auVar9._4_4_ = param_2;
  auVar9._0_4_ = param_2;
  auVar9._8_4_ = param_2;
  auVar9._12_4_ = param_2;
  auVar12._4_4_ = param_3;
  auVar12._0_4_ = param_3;
  auVar12._8_4_ = param_3;
  auVar12._12_4_ = param_3;
  auVar8._8_8_ = 0xfffffff8;
  auVar8._0_8_ = 0xfffffff0ffffffe8;
  auVar12 = NEON_ushl(auVar12,auVar8,4);
  auVar9 = NEON_ushl(auVar9,auVar8,4);
  *(ulong *)param_5 =
       CONCAT17(auVar12[0xc],
                CONCAT16(auVar12[8],
                         CONCAT15(auVar12[4],
                                  CONCAT14(auVar12[0],
                                           CONCAT13(auVar9[0xc],
                                                    CONCAT12(auVar9[8],CONCAT11(auVar9[4],auVar9[0])
                                                            ))))));
  if (*(int *)(param_1 + 0x7c) != 0) {
    param_5[2] = 0;
    param_5[3] = 0;
    param_5[4] = 0;
    param_5[5] = 0;
    return;
  }
  uVar1 = *param_5;
  *(undefined8 *)(param_5 + 2) = *(undefined8 *)(param_1 + 0x68);
  iVar7 = *(int *)(param_1 + 100);
  iVar6 = *(int *)(param_1 + 0x60) + iVar7;
  if (*(char *)(param_1 + 0x55) == '\0') {
    iVar6 = iVar6 + uVar1;
    iVar7 = param_5[1] + iVar7 + iVar6;
    *(int *)(param_1 + 0x60) = iVar6;
    *(int *)(param_1 + 100) = iVar7;
    puVar5 = param_4;
    do {
      puVar4 = puVar5 + 2;
      iVar6 = iVar6 + iVar7 + *puVar5;
      iVar7 = puVar5[1] + iVar7 + iVar6;
      puVar5 = puVar4;
    } while (puVar4 < (uint *)((long)param_4 + (long)*(int *)(param_1 + 0x38)));
  }
  else {
    uVar1 = (uVar1 & 0xff00ff00) >> 8 | (uVar1 & 0xff00ff) << 8;
    iVar6 = iVar6 + (uVar1 >> 0x10 | uVar1 << 0x10);
    uVar1 = (param_5[1] & 0xff00ff00) >> 8 | (param_5[1] & 0xff00ff) << 8;
    iVar7 = (uVar1 >> 0x10 | uVar1 << 0x10) + iVar7 + iVar6;
    *(int *)(param_1 + 0x60) = iVar6;
    *(int *)(param_1 + 100) = iVar7;
    puVar5 = param_4;
    do {
      puVar4 = puVar5 + 2;
      uVar1 = (*puVar5 & 0xff00ff00) >> 8 | (*puVar5 & 0xff00ff) << 8;
      uVar2 = (puVar5[1] & 0xff00ff00) >> 8 | (puVar5[1] & 0xff00ff) << 8;
      iVar6 = iVar6 + iVar7 + (uVar1 >> 0x10 | uVar1 << 0x10);
      iVar7 = (uVar2 >> 0x10 | uVar2 << 0x10) + iVar7 + iVar6;
      puVar5 = puVar4;
    } while (puVar4 < (uint *)((long)param_4 + (long)*(int *)(param_1 + 0x38)));
  }
  auVar10._4_4_ = iVar6;
  auVar10._0_4_ = iVar6;
  auVar10._8_4_ = iVar6;
  auVar10._12_4_ = iVar6;
  *(int *)(param_1 + 0x60) = iVar6;
  *(int *)(param_1 + 100) = iVar7;
  auVar9 = NEON_ushl(auVar10,auVar8,4);
  param_5[4] = CONCAT13(auVar9[0xc],CONCAT12(auVar9[8],CONCAT11(auVar9[4],auVar9[0])));
  uVar3 = *(undefined4 *)(param_1 + 100);
  auVar11._4_4_ = uVar3;
  auVar11._0_4_ = uVar3;
  auVar11._8_4_ = uVar3;
  auVar11._12_4_ = uVar3;
  auVar8 = NEON_ushl(auVar11,auVar8,4);
  param_5[5] = CONCAT13(auVar8[0xc],CONCAT12(auVar8[8],CONCAT11(auVar8[4],auVar8[0])));
  return;
}

