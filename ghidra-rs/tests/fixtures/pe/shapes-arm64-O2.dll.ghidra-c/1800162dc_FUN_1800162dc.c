
undefined1  [16] FUN_1800162dc(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong *puVar2;
  undefined1 auVar3 [16];
  ulonglong local_90;
  ushort local_88;
  ulonglong local_80;
  undefined2 local_78;
  ulonglong local_70;
  uint uStack_68;
  ulonglong local_60;
  ulonglong local_58;
  ulonglong local_50;
  ulonglong uStack_48;
  ulonglong local_40;
  ushort local_38;
  ulonglong local_30;
  ushort local_28;
  
  uVar1 = param_2 & 0x7fff;
  local_88 = (ushort)param_2;
  local_90 = param_1;
  if (uVar1 == 0x7fff) {
    local_28 = local_88 ^ 0x8000;
    local_40 = param_1;
    local_38 = local_88;
  }
  else {
    if (((param_1 == 0xc90fdaa22168c235) && (uVar1 == 0x3ffe)) ||
       (0x3ffe < (ulonglong)uVar1 ||
        CARRY8((ulonglong)uVar1 - 0x3fff,(ulonglong)(0xc90fdaa22168c234 < param_1)))) {
      uVar1 = FUN_180009424(&local_90,&local_80);
      uVar1 = uVar1 & 3;
      if (uVar1 < 2) {
        if (uVar1 != 0) {
          FUN_18000d9fc(&local_30,&local_80,local_70,uStack_68,1);
          goto LAB_1800163fc;
        }
        puVar2 = &local_58;
        FUN_18000d67c(&local_60,&local_80,local_70,uStack_68);
      }
      else if (uVar1 == 2) {
        FUN_18000d67c(&local_30,&local_80,local_70,uStack_68);
LAB_1800163fc:
        puVar2 = &local_40;
        local_40 = CONCAT62(local_40._2_6_,local_28) ^ 0x8000;
        local_60 = local_30;
      }
      else {
        puVar2 = &uStack_48;
        FUN_18000d9fc(&local_50,&local_80,local_70,uStack_68,1);
        local_60 = local_50;
      }
      local_78 = (undefined2)*puVar2;
      local_80 = local_60;
      goto LAB_180016434;
    }
    if (0x3fbe < uVar1) {
      FUN_18000d67c(&local_80,&local_90,0,0);
      goto LAB_180016434;
    }
    local_40 = 0x8000000000000000;
    local_38 = 0x3fff;
    local_28 = local_88;
  }
  local_30 = param_1;
  FUN_18001b578(&local_80,&local_40,&local_30);
LAB_180016434:
  auVar3._8_2_ = local_78;
  auVar3._0_8_ = local_80;
  auVar3._10_6_ = 0;
  return auVar3;
}

