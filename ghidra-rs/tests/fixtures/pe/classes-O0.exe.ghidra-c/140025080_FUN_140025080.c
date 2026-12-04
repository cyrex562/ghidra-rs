
undefined8 FUN_140025080(undefined4 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  longlong lVar5;
  undefined8 uVar6;
  ushort uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dc_01;
  undefined4 extraout_XMM0_Dc_02;
  undefined4 extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 extraout_XMM0_Dd_01;
  undefined4 extraout_XMM0_Dd_02;
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  undefined4 uStack_18c;
  ulonglong local_188 [2];
  undefined4 local_178;
  undefined4 uStack_174;
  undefined4 local_168;
  undefined4 uStack_164;
  undefined4 uStack_160;
  undefined4 uStack_15c;
  undefined1 local_158 [16];
  ulonglong local_148 [2];
  undefined1 local_138 [16];
  ulonglong local_128 [2];
  undefined4 local_118;
  undefined4 uStack_114;
  undefined4 uStack_110;
  undefined4 uStack_10c;
  ulonglong local_108 [2];
  undefined4 local_f8;
  undefined4 uStack_f4;
  undefined4 uStack_f0;
  undefined4 uStack_ec;
  ulonglong local_e8 [2];
  undefined4 local_d8;
  undefined4 uStack_d4;
  undefined4 uStack_d0;
  undefined4 uStack_cc;
  undefined1 local_c8 [16];
  undefined1 local_b8 [16];
  ulonglong local_a8 [2];
  undefined1 local_98 [16];
  ulonglong local_88 [13];
  
  uVar8 = *param_1;
  uVar9 = param_1[1];
  uVar3 = (undefined4)*(longlong *)(param_1 + 2);
  uVar4 = param_1[3];
  lVar5 = *(longlong *)(param_1 + 2);
  uVar7 = (ushort)((ulonglong)lVar5 >> 0x30) & 0x7fff;
  local_188[0] = 0;
  local_188[1] = 0;
  local_198 = uVar8;
  uStack_194 = uVar9;
  uStack_190 = uVar3;
  uStack_18c = uVar4;
  uVar6 = FUN_14002f0b0((ulonglong *)&local_198,local_188);
  if ((int)uVar6 != 0 && uVar7 < 0x406f) {
    local_108[0] = 0;
    local_108[1] = 0x406f000000000000;
    local_118 = uVar8;
    uStack_114 = uVar9;
    uStack_110 = uVar3;
    uStack_10c = uVar4;
    uVar1 = FUN_14002ee40((ulonglong *)&local_118,local_108);
    local_148[0] = 0;
    local_148[1] = 0xc06f000000000000;
    local_158._8_4_ = extraout_XMM0_Dc;
    local_158._0_8_ = uVar1;
    local_158._12_4_ = extraout_XMM0_Dd;
    uVar1 = FUN_14002ee40((ulonglong *)local_158,local_148);
    local_e8[0] = 0;
    local_e8[1] = 0xc06f000000000000;
    local_f8 = uVar8;
    uStack_f4 = uVar9;
    uStack_f0 = uVar3;
    uStack_ec = uVar4;
    uVar2 = FUN_14002ee40((ulonglong *)&local_f8,local_e8);
    local_128[0] = 0;
    local_128[1] = 0x406f000000000000;
    local_138._8_4_ = extraout_XMM0_Dc_00;
    local_138._0_8_ = uVar2;
    local_138._12_4_ = extraout_XMM0_Dd_00;
    uVar2 = FUN_14002ee40((ulonglong *)local_138,local_128);
    local_178 = (int)uVar1;
    uStack_174 = (int)(uVar1 >> 0x20);
    if (-1 >= lVar5) {
      local_178 = (int)uVar2;
      uStack_174 = (int)(uVar2 >> 0x20);
    }
    local_168 = uVar8;
    uStack_164 = uVar9;
    uStack_160 = uVar3;
    uStack_15c = uVar4;
    uVar1 = FUN_14002dd60((ulonglong *)&local_178,&local_168);
    if (uVar7 < 0x3fff) {
      if (-1 < lVar5) {
        uVar8 = 0;
        uVar9 = 0;
      }
      else {
        uVar8 = 0;
        uVar9 = 0;
      }
    }
    else {
      local_a8[0] = 0;
      local_a8[1] = 0;
      local_b8._8_4_ = extraout_XMM0_Dc_01;
      local_b8._0_8_ = uVar1;
      local_b8._12_4_ = extraout_XMM0_Dd_01;
      uVar6 = FUN_14002f0b0((ulonglong *)local_b8,local_a8);
      local_c8._8_4_ = extraout_XMM0_Dc_01;
      local_c8._0_8_ = uVar1;
      local_c8._12_4_ = extraout_XMM0_Dd_01;
      local_d8 = uVar8;
      uStack_d4 = uVar9;
      uStack_d0 = uVar3;
      uStack_cc = uVar4;
      uVar1 = FUN_14002ee40((ulonglong *)&local_d8,(ulonglong *)local_c8);
      uVar8 = (undefined4)uVar1;
      uVar9 = (undefined4)(uVar1 >> 0x20);
      if ((int)uVar6 < 0) {
        local_88[0] = 0;
        local_88[1] = 0x3fff000000000000;
        local_98._8_4_ = extraout_XMM0_Dc_02;
        local_98._0_8_ = uVar1;
        local_98._12_4_ = extraout_XMM0_Dd_02;
        uVar1 = FUN_14002ee40((ulonglong *)local_98,local_88);
        uVar8 = (undefined4)uVar1;
        uVar9 = (undefined4)(uVar1 >> 0x20);
      }
    }
  }
  return CONCAT44(uVar9,uVar8);
}

