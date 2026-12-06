
undefined1 (*) [10] FUN_140009a70(undefined1 (*param_1) [10],undefined1 (*param_2) [10])

{
  undefined8 uVar1;
  ushort uVar2;
  ulonglong uVar3;
  byte bVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined1 local_d8 [16];
  undefined1 local_c8 [10];
  ulonglong local_b8;
  ulonglong uStack_b0;
  undefined1 local_a8 [16];
  ulonglong local_98 [2];
  undefined1 local_88 [16];
  ulonglong local_78;
  ulonglong uStack_70;
  undefined1 local_68 [2] [10];
  undefined1 *local_50;
  undefined1 **local_48;
  undefined1 local_3c [10];
  
  local_68[0] = *param_2;
  local_3c = local_68[0];
  local_b8 = FUN_140028320((longlong *)local_68);
  local_88._8_4_ = extraout_XMM0_Dc;
  local_88._0_8_ = local_b8;
  local_88._12_4_ = extraout_XMM0_Dd;
  uVar1 = local_88._8_8_;
  uVar2 = (ushort)((uint)extraout_XMM0_Dd >> 0x10) & 0x7fff;
  if (uVar2 < 0x406f) {
    bVar4 = 1;
    if (0x3ffe < uVar2) {
      bVar4 = (char)uVar2 + 0x11;
    }
    uVar5 = 0xffffffffffffffff;
    uVar3 = 0xffffffffffffffff >> (bVar4 & 0x3f);
    if ((bVar4 & 0x40) == 0) {
      uVar6 = uVar3;
    }
    else {
      uVar6 = 0;
      uVar5 = uVar3;
    }
    if ((uVar5 & local_b8) != 0 || (uVar6 & local_88._8_8_) != 0) {
      local_98[0] = 0;
      local_98[1] = 0x4077000000000000;
      local_a8._8_4_ = extraout_XMM0_Dc;
      local_a8._0_8_ = local_b8;
      local_a8._12_4_ = extraout_XMM0_Dd;
      uVar3 = FUN_140020f10((ulonglong *)local_a8,local_98);
      local_d8._8_4_ = extraout_XMM0_Dc_00;
      local_d8._0_8_ = uVar3;
      local_d8._12_4_ = extraout_XMM0_Dd_00;
      local_50 = local_d8;
      local_48 = &local_50;
      local_b8 = ~uVar5 & local_b8;
      uStack_b0 = ~uVar6 & uVar1;
      local_78 = local_b8;
      uStack_70 = uStack_b0;
      FUN_1400276f0((ulonglong *)local_c8,&local_b8);
      local_3c = local_c8;
    }
  }
  *param_1 = local_3c;
  return param_1;
}

