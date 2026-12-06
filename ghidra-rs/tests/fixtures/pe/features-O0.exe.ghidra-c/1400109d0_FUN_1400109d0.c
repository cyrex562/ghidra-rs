
undefined8 FUN_1400109d0(undefined4 *param_1)

{
  ulonglong uVar1;
  uint uVar2;
  undefined8 uVar3;
  ushort uStack_19a;
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  uint uStack_18c;
  ulonglong local_188 [2];
  undefined4 local_178;
  undefined4 uStack_174;
  undefined4 uStack_170;
  uint uStack_16c;
  ulonglong local_168 [2];
  ulonglong local_158;
  undefined8 uStack_150;
  ulonglong local_148 [2];
  ulonglong local_138;
  undefined8 uStack_130;
  ulonglong local_128 [2];
  ulonglong local_118;
  undefined8 uStack_110;
  ulonglong local_108 [2];
  ulonglong local_f8;
  undefined8 uStack_f0;
  undefined4 local_e8;
  undefined4 uStack_e4;
  undefined4 uStack_e0;
  uint uStack_dc;
  ulonglong local_d8 [2];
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
  ulonglong local_58;
  undefined8 uStack_50;
  
  local_178 = *param_1;
  uStack_174 = param_1[1];
  uStack_170 = param_1[2];
  uStack_16c = param_1[3];
  uStack_19a = (ushort)(uStack_16c >> 0x10);
  if ((uStack_19a & 0x7fff) == 0x7fff) {
    local_88 = local_178;
    uStack_84 = uStack_174;
    uStack_80 = uStack_170;
    uStack_7c = uStack_16c;
    local_78 = local_178;
    uStack_74 = uStack_174;
    uStack_70 = uStack_170;
    uStack_6c = uStack_16c;
    uVar1 = FUN_14001fe30((ulonglong *)&local_88,&local_78);
    local_178 = (undefined4)uVar1;
    uStack_174 = (undefined4)(uVar1 >> 0x20);
  }
  else {
    uStack_18c = uStack_16c & 0x7fffffff;
    local_188[0] = 0x8469898cc51701b8;
    local_188[1] = 0x3ffe921fb54442d1;
    local_198 = local_178;
    uStack_194 = uStack_174;
    uStack_190 = uStack_170;
    uVar3 = FUN_140021180((ulonglong *)&local_198,local_188);
    if ((int)uVar3 < 0) {
      if ((uStack_19a & 0x7fff) < 0x3fc7) {
        local_b8[0] = 0;
        local_b8[1] = 0x3f87000000000000;
        local_c8 = local_178;
        uStack_c4 = uStack_174;
        uStack_c0 = uStack_170;
        uStack_bc = uStack_16c;
        FUN_14001f060((ulonglong *)&local_c8,local_b8);
        local_98[0] = 0;
        local_98[1] = 0x4077000000000000;
        local_a8 = local_178;
        uStack_a4 = uStack_174;
        uStack_a0 = uStack_170;
        uStack_9c = uStack_16c;
        FUN_140020f10((ulonglong *)&local_a8,local_98);
      }
      else {
        local_d8[0] = 0;
        local_d8[1] = 0;
        local_e8 = local_178;
        uStack_e4 = uStack_174;
        uStack_e0 = uStack_170;
        uStack_dc = uStack_16c;
        uVar3 = FUN_14000fef0((ulonglong *)&local_e8,local_d8,0);
        local_178 = (undefined4)uVar3;
        uStack_174 = (undefined4)((ulonglong)uVar3 >> 0x20);
      }
    }
    else {
      uVar2 = FUN_14000c0e0((ulonglong *)&local_178,&local_68);
      switch(uVar2 & 3) {
      case 0:
        local_f8 = local_58;
        uStack_f0 = uStack_50;
        uVar3 = FUN_14000fef0(local_108,&local_f8,1);
        local_178 = (undefined4)uVar3;
        uStack_174 = (undefined4)((ulonglong)uVar3 >> 0x20);
        break;
      case 1:
        local_118 = local_58;
        uStack_110 = uStack_50;
        uVar1 = FUN_14000fa30(local_128,&local_118);
        local_178 = (undefined4)uVar1;
        uStack_174 = (undefined4)(uVar1 >> 0x20);
        break;
      case 2:
        local_138 = local_58;
        uStack_130 = uStack_50;
        uVar3 = FUN_14000fef0(local_148,&local_138,1);
        local_178 = (undefined4)uVar3;
        uStack_174 = (undefined4)((ulonglong)uVar3 >> 0x20);
        break;
      case 3:
        local_158 = local_58;
        uStack_150 = uStack_50;
        uVar1 = FUN_14000fa30(local_168,&local_158);
        local_178 = (undefined4)uVar1;
        uStack_174 = (undefined4)(uVar1 >> 0x20);
      }
    }
  }
  return CONCAT44(uStack_174,local_178);
}

