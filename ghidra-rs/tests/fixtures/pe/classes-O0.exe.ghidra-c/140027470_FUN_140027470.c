
undefined8 FUN_140027470(undefined4 *param_1)

{
  ulonglong uVar1;
  undefined4 uVar2;
  uint uVar3;
  undefined8 uVar4;
  ushort uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  ulonglong local_168 [2];
  ulonglong local_158;
  undefined8 uStack_150;
  undefined4 local_148;
  undefined4 uStack_144;
  undefined4 uStack_140;
  undefined4 uStack_13c;
  undefined4 local_138;
  undefined4 uStack_134;
  undefined4 uStack_130;
  uint uStack_12c;
  ulonglong local_128 [2];
  undefined4 local_118;
  undefined4 uStack_114;
  undefined4 uStack_110;
  uint uStack_10c;
  ulonglong local_108 [2];
  ulonglong local_f8;
  undefined8 uStack_f0;
  ulonglong local_e8 [2];
  ulonglong local_d8;
  undefined8 uStack_d0;
  ulonglong local_c8 [2];
  ulonglong local_b8;
  undefined8 uStack_b0;
  ulonglong local_a8 [2];
  ulonglong local_98;
  undefined8 uStack_90;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  uint uStack_7c;
  ulonglong local_78 [2];
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  uint uStack_5c;
  ulonglong local_58 [2];
  undefined4 local_48;
  undefined4 uStack_44;
  undefined4 uStack_40;
  uint uStack_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 uStack_30;
  uint uStack_2c;
  
  uVar6 = *param_1;
  uVar7 = param_1[1];
  uVar2 = param_1[2];
  uVar3 = param_1[3];
  uStack_13c._2_2_ = (ushort)(uVar3 >> 0x10);
  uVar5 = uStack_13c._2_2_ & 0x7fff;
  local_148 = uVar6;
  uStack_144 = uVar7;
  uStack_140 = uVar2;
  uStack_13c = uVar3;
  if (uVar5 == 0x7fff) {
    local_48 = uVar6;
    uStack_44 = uVar7;
    uStack_40 = uVar2;
    uStack_3c = uVar3;
    local_38 = uVar6;
    uStack_34 = uVar7;
    uStack_30 = uVar2;
    uStack_2c = uVar3;
    uVar1 = FUN_14002dd60((ulonglong *)&local_48,&local_38);
    uVar6 = (undefined4)uVar1;
    uVar7 = (undefined4)(uVar1 >> 0x20);
  }
  else {
    uStack_12c = uVar3 & 0x7fffffff;
    local_128[0] = 0x8469898cc51701b8;
    local_128[1] = 0x3ffe921fb54442d1;
    local_138 = uVar6;
    uStack_134 = uVar7;
    uStack_130 = uVar2;
    uVar4 = FUN_14002f0b0((ulonglong *)&local_138,local_128);
    if ((int)uVar4 < 0) {
      if (uVar5 < 0x3f8f) {
        local_58[0] = 0;
        local_58[1] = 0x3fff000000000000;
        local_68 = uVar6;
        uStack_64 = uVar7;
        uStack_60 = uVar2;
        uStack_5c = uVar3;
        uVar1 = FUN_14002ee40((ulonglong *)&local_68,local_58);
        uVar6 = (undefined4)uVar1;
        uVar7 = (undefined4)(uVar1 >> 0x20);
      }
      else {
        local_78[0] = 0;
        local_78[1] = 0;
        local_88 = uVar6;
        uStack_84 = uVar7;
        uStack_80 = uVar2;
        uStack_7c = uVar3;
        uVar1 = FUN_14001d960((ulonglong *)&local_88,local_78);
        uVar6 = (undefined4)uVar1;
        uVar7 = (undefined4)(uVar1 >> 0x20);
      }
    }
    else {
      local_118 = uVar6;
      uStack_114 = uVar7;
      uStack_110 = uVar2;
      uStack_10c = uVar3;
      uVar3 = FUN_14001a010((ulonglong *)&local_118,(undefined1 (*) [16])local_168);
      switch(uVar3 & 3) {
      case 0:
        local_98 = local_158;
        uStack_90 = uStack_150;
        local_a8[0] = local_168[0];
        local_a8[1] = local_168[1];
        uVar1 = FUN_14001d960(local_a8,&local_98);
        uVar6 = (undefined4)uVar1;
        uVar7 = (undefined4)(uVar1 >> 0x20);
        break;
      case 1:
        local_b8 = local_158;
        uStack_b0 = uStack_150;
        local_c8[0] = local_168[0];
        local_c8[1] = local_168[1];
        uVar4 = FUN_14001de20(local_c8,&local_b8,1);
        uVar6 = (undefined4)uVar4;
        uVar7 = (undefined4)((ulonglong)uVar4 >> 0x20);
        break;
      case 2:
        local_d8 = local_158;
        uStack_d0 = uStack_150;
        local_e8[0] = local_168[0];
        local_e8[1] = local_168[1];
        uVar1 = FUN_14001d960(local_e8,&local_d8);
        uVar6 = (undefined4)uVar1;
        uVar7 = (undefined4)(uVar1 >> 0x20);
        break;
      case 3:
        local_f8 = local_158;
        uStack_f0 = uStack_150;
        local_108[0] = local_168[0];
        local_108[1] = local_168[1];
        uVar4 = FUN_14001de20(local_108,&local_f8,1);
        uVar6 = (undefined4)uVar4;
        uVar7 = (undefined4)((ulonglong)uVar4 >> 0x20);
      }
    }
  }
  return CONCAT44(uVar7,uVar6);
}

