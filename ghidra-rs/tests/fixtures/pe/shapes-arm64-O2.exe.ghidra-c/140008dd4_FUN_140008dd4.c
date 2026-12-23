
undefined1  [16] FUN_140008dd4(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  undefined1 auVar3 [16];
  ulonglong local_70;
  undefined2 local_68;
  undefined6 uStack_66;
  ulonglong local_60;
  ulonglong uStack_58;
  ulonglong auStack_50 [2];
  ulonglong local_40;
  undefined2 local_38;
  ulonglong local_30;
  ulonglong uStack_28;
  
  uVar1 = param_2 & 0x7fff;
  local_68 = (undefined2)param_2;
  local_70 = param_1;
  local_40 = param_1;
  local_38 = local_68;
  if (uVar1 == 0x7fff) {
    uStack_28 = CONCAT62(uStack_28._2_6_,local_68) ^ 0x8000;
    local_30 = param_1;
    FUN_14001b788(&local_60,&local_40,&local_30);
  }
  else {
    if (((param_1 == 0xc90fdaa22168c235) && (uVar1 == 0x3ffe)) ||
       (0x3ffe < (ulonglong)uVar1 ||
        CARRY8((ulonglong)uVar1 - 0x3fff,(ulonglong)(0xc90fdaa22168c234 < param_1)))) {
      uVar1 = FUN_140009634(&local_70,&local_60);
      FUN_14000a80c(&local_30,&local_60,auStack_50,uVar1 & 1);
      uVar2 = uStack_28 & 0xffff;
      local_60 = local_30;
      goto LAB_140008ee8;
    }
    if (uVar1 < 0x3fdf) {
      uVar2 = CONCAT62(uStack_66,local_68);
      if (uVar1 == 0) {
        FUN_14001aa78(param_1,(uint)uVar2,0x8000000000000000,0x3f87);
      }
      else {
        local_30 = 0x8000000000000000;
        uStack_28 = CONCAT62(uStack_28._2_6_,0x4077);
        FUN_14001b788(&local_60,&local_40,&local_30);
      }
      local_60 = param_1;
      goto LAB_140008ee8;
    }
    FUN_14000a80c(&local_60,&local_70,(ulonglong *)&DAT_1400267e8,0);
  }
  uVar2 = uStack_58 & 0xffff;
LAB_140008ee8:
  auVar3._8_8_ = uVar2 & 0xffff;
  auVar3._0_8_ = local_60;
  return auVar3;
}

