
undefined1 *
FUN_00406b00(ulonglong *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
            uint param_6)

{
  uint uVar1;
  undefined1 *puVar2;
  uint uVar3;
  uint *puVar4;
  ulonglong *puVar5;
  ulonglong extraout_d16;
  ulonglong extraout_d17;
  undefined1 local_8c [4];
  uint local_88;
  uint uStack_84;
  uint uStack_80;
  uint local_7c;
  ulonglong local_78;
  ulonglong uStack_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined4 local_58;
  undefined4 uStack_54;
  undefined4 local_50;
  uint local_4c;
  uint local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  undefined8 local_38;
  ulonglong uStack_30;
  
  uStack_80 = param_5;
  uVar1 = (param_6 & 0x7fffffff) >> 0x10;
  local_7c = param_6;
  local_88 = param_3;
  uStack_84 = param_4;
  local_48 = param_3;
  local_44 = param_4;
  if (uVar1 == 0x7fff) {
    local_40 = param_5;
    local_38 = CONCAT44(param_4,param_3);
    uStack_30 = CONCAT44(param_6,param_5) ^ 0x8000000000000000;
    local_3c = param_6;
    puVar2 = (undefined1 *)FUN_004201e0((uint *)&local_68,&local_48,(uint *)&local_38);
  }
  else {
    uVar3 = param_6 & 0x7fffffff;
    if (uVar3 < 0x7fff0000 ||
        0x7fff0000 - uVar3 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) {
      if (uVar3 < 0x3ffe9220 &&
          (uint)(0xb54442d1 < param_5 ||
                param_5 + 0x4abbbd2f <
                (uint)(0x8469898c < param_4 || param_4 + 0x7b967674 < (uint)(0xc51701b7 < param_3)))
          <= uVar3 + 0xc0016de1) {
        puVar4 = &DAT_00433a38;
      }
      else {
        puVar4 = &DAT_00433a40;
        if ((uVar3 == 0x3ffe921f && param_4 == 0x8469898c) &&
            (param_5 == 0xb54442d1 && param_3 == 0xc51701b8)) {
          puVar4 = &DAT_00433a30;
        }
      }
    }
    else {
      puVar4 = &DAT_00433a28;
    }
    if ((~*puVar4 & 0x80000000) + (~puVar4[1] & 1) == 0) {
      if (uVar1 < 0x3fc7) {
        if (uVar1 == 0) {
          FUN_0041f15c(&local_38,0,param_3,param_4,param_5,param_6,0,0,0,0x3f870000);
          local_68 = extraout_d16;
          local_60 = extraout_d17;
        }
        else {
          local_38 = 0;
          uStack_30 = 0x4077000000000000;
          local_40 = param_5;
          local_3c = param_6;
          FUN_004201e0((uint *)&local_68,&local_48,(uint *)&local_38);
          local_78 = local_68;
          uStack_70 = local_60;
        }
        local_60 = local_60 & 0xffff0000ffff0000 | (ulonglong)param_5 & 0xffff;
        local_68 = local_68 & 0xffff0000ffff0000 | (ulonglong)param_3 & 0xffff;
        puVar2 = local_8c;
        goto LAB_00406cba;
      }
      puVar5 = &local_68;
      local_58 = 0;
      uStack_54 = 0;
      local_50 = 0;
      local_4c = 0;
      uVar1 = 0;
      local_60._0_4_ = 0x3fc6;
    }
    else {
      uVar1 = FUN_00406e30(&local_88,(uint *)&local_68);
      uVar1 = uVar1 & 1;
      puVar5 = &local_38;
      param_3 = (uint)local_68;
      param_4 = local_68._4_4_;
      param_5 = (uint)local_60;
      param_6 = local_60._4_4_;
    }
    puVar2 = (undefined1 *)
             FUN_0040a0d0((uint *)puVar5,(uint)local_60,param_3,param_4,param_5,param_6,local_58,
                          uStack_54,local_50,local_4c,uVar1);
    local_68 = *puVar5;
    local_60 = puVar5[1];
  }
LAB_00406cba:
  *param_1 = local_68;
  param_1[1] = local_60;
  return puVar2;
}

