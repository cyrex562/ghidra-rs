
undefined1  [16] FUN_14000eed0(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  undefined1 auVar3 [16];
  ulonglong local_90;
  undefined2 local_88;
  undefined6 uStack_86;
  ulonglong local_80;
  ulonglong uStack_78;
  ulonglong local_70;
  uint uStack_68;
  ulonglong local_60;
  ushort local_58;
  ulonglong local_50;
  ushort local_48;
  ulonglong local_40;
  undefined2 local_38;
  ulonglong local_30;
  ulonglong uStack_28;
  
  uVar1 = param_2 & 0x7fff;
  local_88 = (undefined2)param_2;
  local_90 = param_1;
  local_40 = param_1;
  local_38 = local_88;
  if (uVar1 == 0x7fff) {
    uStack_28 = CONCAT62(uStack_28._2_6_,local_88) ^ 0x8000;
    local_30 = param_1;
    FUN_14001b788(&local_80,&local_40,&local_30);
  }
  else {
    if (((param_1 == 0xc90fdaa22168c235) && (uVar1 == 0x3ffe)) ||
       (0x3ffe < (ulonglong)uVar1 ||
        CARRY8((ulonglong)uVar1 - 0x3fff,(ulonglong)(0xc90fdaa22168c234 < param_1)))) {
      uVar1 = FUN_140009634(&local_90,&local_80);
      uVar1 = uVar1 & 3;
      if (uVar1 < 2) {
        if (uVar1 == 0) {
          FUN_14000dc0c(&local_60,&local_80,local_70,uStack_68,1);
          uVar2 = (ulonglong)local_58;
          local_80 = local_60;
        }
        else {
          FUN_14000d88c(&local_50,&local_80,local_70,uStack_68);
          uVar2 = (ulonglong)local_48;
          local_80 = local_50;
        }
      }
      else {
        if (uVar1 == 2) {
          FUN_14000dc0c(&local_30,&local_80,local_70,uStack_68,1);
        }
        else {
          FUN_14000d88c(&local_30,&local_80,local_70,uStack_68);
        }
        uVar2 = (ulonglong)((ushort)uStack_28 ^ 0x8000);
        local_80 = local_30;
      }
      goto LAB_14000f0ac;
    }
    if (uVar1 < 0x3fdf) {
      uVar2 = CONCAT62(uStack_86,local_88);
      if (uVar1 == 0) {
        FUN_14001aa78(param_1,(uint)uVar2,0x8000000000000000,0x3f87);
      }
      else {
        local_30 = 0x8000000000000000;
        uStack_28 = CONCAT62(uStack_28._2_6_,0x4077);
        FUN_14001b788(&local_80,&local_40,&local_30);
      }
      local_80 = param_1;
      goto LAB_14000f0ac;
    }
    FUN_14000dc0c(&local_80,&local_90,0,0,0);
  }
  uVar2 = uStack_78 & 0xffff;
LAB_14000f0ac:
  auVar3._8_8_ = uVar2 & 0xffff;
  auVar3._0_8_ = local_80;
  return auVar3;
}

