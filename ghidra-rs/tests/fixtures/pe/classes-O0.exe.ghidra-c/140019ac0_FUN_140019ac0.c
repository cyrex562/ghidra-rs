
undefined8 FUN_140019ac0(undefined4 *param_1)

{
  ulonglong uVar1;
  undefined4 uVar2;
  uint uVar3;
  uint uVar4;
  undefined8 uVar5;
  undefined4 *puVar6;
  undefined8 *puVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  ushort uStack_13a;
  undefined4 local_138;
  undefined4 uStack_134;
  undefined4 uStack_130;
  uint uStack_12c;
  ulonglong local_128 [2];
  undefined4 local_118;
  undefined4 uStack_114;
  undefined4 uStack_110;
  uint uStack_10c;
  undefined4 local_108 [4];
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined4 local_e8;
  undefined4 uStack_e4;
  undefined4 uStack_e0;
  uint uStack_dc;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined4 local_c8;
  undefined4 uStack_c4;
  undefined4 uStack_c0;
  uint uStack_bc;
  ulonglong local_b8 [2];
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 uStack_a0;
  uint uStack_9c;
  ulonglong local_98 [2];
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  uint uStack_7c;
  undefined4 local_78;
  undefined4 uStack_74;
  undefined4 uStack_70;
  uint uStack_6c;
  undefined1 local_68 [16];
  undefined8 local_58;
  undefined8 uStack_50;
  
  puVar6 = &local_e8;
  uVar8 = *param_1;
  uVar9 = param_1[1];
  uVar2 = param_1[2];
  uVar3 = param_1[3];
  uStack_13a = (ushort)(uVar3 >> 0x10);
  if ((uStack_13a & 0x7fff) == 0x7fff) {
    local_88 = uVar8;
    uStack_84 = uVar9;
    uStack_80 = uVar2;
    uStack_7c = uVar3;
    local_78 = uVar8;
    uStack_74 = uVar9;
    uStack_70 = uVar2;
    uStack_6c = uVar3;
    uVar1 = FUN_14002dd60((ulonglong *)&local_88,&local_78);
    uVar8 = (undefined4)uVar1;
    uVar9 = (undefined4)(uVar1 >> 0x20);
  }
  else {
    uStack_12c = uVar3 & 0x7fffffff;
    local_128[0] = 0x8469898cc51701b8;
    local_128[1] = 0x3ffe921fb54442d1;
    local_138 = uVar8;
    uStack_134 = uVar9;
    uStack_130 = uVar2;
    uVar5 = FUN_14002f0b0((ulonglong *)&local_138,local_128);
    if ((int)uVar5 < 0) {
      if ((uStack_13a & 0x7fff) < 0x3fc7) {
        local_b8[0] = 0;
        local_b8[1] = 0x3f87000000000000;
        local_c8 = uVar8;
        uStack_c4 = uVar9;
        uStack_c0 = uVar2;
        uStack_bc = uVar3;
        FUN_14002cf90((ulonglong *)&local_c8,local_b8);
        local_98[0] = 0;
        local_98[1] = 0x4077000000000000;
        local_a8 = uVar8;
        uStack_a4 = uVar9;
        uStack_a0 = uVar2;
        uStack_9c = uVar3;
        FUN_14002ee40((ulonglong *)&local_a8,local_98);
        goto LAB_140019c09;
      }
      local_d8 = 0;
      uStack_d0 = 0;
      puVar7 = &local_d8;
      uVar4 = 0;
      local_e8 = uVar8;
      uStack_e4 = uVar9;
      uStack_e0 = uVar2;
      uStack_dc = uVar3;
    }
    else {
      local_118 = uVar8;
      uStack_114 = uVar9;
      uStack_110 = uVar2;
      uStack_10c = uVar3;
      uVar4 = FUN_14001a010((ulonglong *)&local_118,&local_68);
      uVar4 = uVar4 & 1;
      local_f8 = local_58;
      uStack_f0 = uStack_50;
      puVar6 = local_108;
      puVar7 = &local_f8;
    }
    uVar5 = FUN_14001b230(puVar6,(undefined4 *)puVar7,uVar4);
    uVar8 = (undefined4)uVar5;
    uVar9 = (undefined4)((ulonglong)uVar5 >> 0x20);
  }
LAB_140019c09:
  return CONCAT44(uVar9,uVar8);
}

