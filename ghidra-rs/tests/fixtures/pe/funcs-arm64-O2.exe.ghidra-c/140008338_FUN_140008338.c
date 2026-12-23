
undefined1  [16] FUN_140008338(ulonglong param_1,ulonglong param_2)

{
  int iVar1;
  uint uVar2;
  ushort uVar3;
  ulonglong local_70;
  ulonglong uStack_68;
  ulonglong local_60;
  ulonglong uStack_58;
  ulonglong local_50;
  ulonglong uStack_48;
  undefined1 local_40 [16];
  
  uVar3 = (ushort)(param_2 >> 0x30) & 0x7fff;
  local_70 = param_1;
  uStack_68 = param_2;
  if (uVar3 == 0x7fff) {
    local_40 = FUN_14001a7a0(param_1,param_2,param_1,param_2);
  }
  else {
    iVar1 = FUN_14001b898(param_1,param_2 & 0x7fffffffffffffff,0x8469898cc51701b8,0x3ffe921fb54442d1
                         );
    if (iVar1 < 0) {
      if (uVar3 < 0x3fc7) {
        if ((param_2 & 0x7fff000000000000) == 0) {
          FUN_140019d28(param_1,param_2,0,0x3f87000000000000);
        }
        else {
          FUN_14001b698(param_1,param_2,0,0x4077000000000000);
        }
        local_40._8_8_ = param_2;
        local_40._0_8_ = param_1;
      }
      else {
        FUN_14000a8b8((undefined1 (*) [16])&local_60,param_1,param_2,0,0,0);
        local_40._8_8_ = uStack_58;
        local_40._0_8_ = local_60;
      }
    }
    else {
      uVar2 = FUN_1400085e8(&local_70,(undefined1 (*) [16])&local_60);
      FUN_14000a8b8(&local_40,local_60,uStack_58,local_50,uStack_48,uVar2 & 1);
    }
  }
  return local_40;
}

