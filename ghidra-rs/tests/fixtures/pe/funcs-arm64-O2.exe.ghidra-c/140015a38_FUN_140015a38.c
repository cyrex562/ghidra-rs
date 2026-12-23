
undefined1  [16] FUN_140015a38(ulonglong param_1,ulonglong param_2)

{
  undefined1 auVar1 [16];
  int iVar2;
  uint uVar3;
  ushort uVar4;
  undefined1 auVar5 [16];
  ulonglong local_70;
  ulonglong uStack_68;
  undefined1 local_60 [16];
  ulonglong local_50;
  ulonglong uStack_48;
  undefined1 local_40 [8];
  ulonglong local_38;
  
  uVar4 = (ushort)(param_2 >> 0x30) & 0x7fff;
  local_70 = param_1;
  uStack_68 = param_2;
  if (uVar4 == 0x7fff) {
    auVar5 = FUN_14001a7a0(param_1,param_2,param_1,param_2);
    return auVar5;
  }
  iVar2 = FUN_14001b898(param_1,param_2 & 0x7fffffffffffffff,0x8469898cc51701b8,0x3ffe921fb54442d1);
  if (iVar2 < 0) {
    if (uVar4 < 0x3f8f) {
      auVar5 = FUN_14001b698(0,0x3fff000000000000,param_1,param_2);
      return auVar5;
    }
    FUN_14000cb80(&local_60,&local_70,0,0);
    return local_60;
  }
  uVar3 = FUN_1400085e8(&local_70,&local_60);
  uVar3 = uVar3 & 3;
  if (uVar3 < 2) {
    if (uVar3 != 0) {
      FUN_14000d664((undefined1 (*) [16])local_40,(ulonglong *)local_60,local_50,uStack_48,1);
LAB_140015b44:
      auVar5._8_8_ = local_38 ^ 0x8000000000000000;
      auVar5._0_8_ = local_40;
      return auVar5;
    }
    FUN_14000cb80((undefined1 (*) [16])local_40,(ulonglong *)local_60,local_50,uStack_48);
  }
  else {
    if (uVar3 == 2) {
      FUN_14000cb80((undefined1 (*) [16])local_40,(ulonglong *)local_60,local_50,uStack_48);
      goto LAB_140015b44;
    }
    FUN_14000d664((undefined1 (*) [16])local_40,(ulonglong *)local_60,local_50,uStack_48,1);
  }
  auVar1._8_8_ = local_38;
  auVar1._0_8_ = local_40;
  return auVar1;
}

