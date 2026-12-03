
undefined8 FUN_14001b990(undefined4 *param_1,uint param_2)

{
  ulonglong uVar1;
  uint uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 local_b8;
  undefined4 uStack_b4;
  undefined4 uStack_b0;
  undefined4 uStack_ac;
  undefined1 local_a8 [16];
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 uStack_90;
  undefined4 uStack_8c;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  undefined4 uStack_7c;
  ulonglong local_78 [2];
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  undefined4 uStack_5c;
  
  uVar4 = *param_1;
  uVar6 = param_1[1];
  uVar9 = param_1[2];
  uVar10 = param_1[3];
  uVar3 = uVar4;
  uVar5 = uVar6;
  uVar7 = uVar9;
  uVar8 = uVar10;
  if ((param_2 & 1) == 0) {
    uVar3 = 0;
    uVar5 = 0;
    uVar7 = 0;
    uVar8 = 0x3fff0000;
  }
  if (2 < param_2 + 1) {
    uVar2 = param_2;
    do {
      uVar2 = (int)uVar2 / 2;
      local_98 = uVar4;
      uStack_94 = uVar6;
      uStack_90 = uVar9;
      uStack_8c = uVar10;
      local_88 = uVar4;
      uStack_84 = uVar6;
      uStack_80 = uVar9;
      uStack_7c = uVar10;
      uVar1 = FUN_14001d330((ulonglong *)&local_98,(ulonglong *)&local_88);
      uVar4 = (undefined4)uVar1;
      uVar6 = (undefined4)(uVar1 >> 0x20);
      local_a8._8_4_ = extraout_XMM0_Dc;
      local_a8._0_8_ = uVar1;
      local_a8._12_4_ = extraout_XMM0_Dd;
      local_b8 = uVar3;
      uStack_b4 = uVar5;
      uStack_b0 = uVar7;
      uStack_ac = uVar8;
      uVar1 = FUN_14001d330((ulonglong *)&local_b8,(ulonglong *)local_a8);
      if ((uVar2 & 1) != 0) {
        uVar3 = (int)uVar1;
        uVar5 = (int)(uVar1 >> 0x20);
        uVar7 = extraout_XMM0_Dc_00;
        uVar8 = extraout_XMM0_Dd_00;
      }
      uVar9 = extraout_XMM0_Dc;
      uVar10 = extraout_XMM0_Dd;
    } while (2 < uVar2 + 1);
  }
  if ((int)param_2 < 0) {
    local_78[0] = 0;
    local_78[1] = 0x3fff000000000000;
    local_68 = uVar3;
    uStack_64 = uVar5;
    uStack_60 = uVar7;
    uStack_5c = uVar8;
    uVar1 = FUN_14001bbe0(local_78,(ulonglong *)&local_68);
    uVar3 = (undefined4)uVar1;
    uVar5 = (undefined4)(uVar1 >> 0x20);
  }
  return CONCAT44(uVar5,uVar3);
}

