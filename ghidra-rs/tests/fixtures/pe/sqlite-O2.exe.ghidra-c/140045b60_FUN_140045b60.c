
ulonglong FUN_140045b60(ulonglong *param_1,ulonglong *param_2,longlong param_3,undefined1 *param_4)

{
  ulonglong uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  byte bVar7;
  ulonglong local_98;
  undefined8 uStack_90;
  ulonglong local_88;
  int local_78;
  ulonglong local_70;
  ulonglong local_58;
  undefined8 uStack_50;
  ulonglong local_48;
  int local_38;
  ulonglong local_30;
  
  bVar7 = *(byte *)(param_3 + 8);
  if (*(byte *)((longlong)param_1 + 10) == bVar7) {
    uVar5 = (**(code **)(param_3 + 0x18))
                      (*(undefined8 *)(param_3 + 0x10),*(undefined4 *)((longlong)param_1 + 0xc),
                       param_1[2],*(undefined4 *)((longlong)param_2 + 0xc),param_2[2]);
    return uVar5;
  }
  local_70 = param_1[5];
  local_78 = 0;
  local_38 = 0;
  local_88 = param_1[2];
  local_98 = *param_1;
  uStack_90 = param_1[1];
  if ((*(byte *)((longlong)param_1 + 9) & 8) == 0) {
    uStack_90 = uStack_90 & 0xffffffffffffe3ff | 0x1000;
  }
  local_48 = param_2[2];
  local_58 = *param_2;
  uStack_50 = param_2[1];
  if ((*(byte *)((longlong)param_2 + 9) & 8) == 0) {
    uStack_50 = uStack_50 & 0xffffffffffffe3ff | 0x1000;
  }
  local_30 = local_70;
  if (((~(uint)uStack_90 & 0x202) == 0) && (uStack_90._2_1_ == bVar7)) {
    uVar5 = local_88;
  }
  else if ((uStack_90 & 1) == 0) {
    uVar5 = FUN_140033110(&local_98,bVar7);
    bVar7 = *(byte *)(param_3 + 8);
  }
  else {
    uVar5 = 0;
  }
  if (((~(uint)uStack_50 & 0x202) == 0) &&
     (uVar6 = local_48, uVar1 = uStack_50, uStack_50._2_1_ == bVar7)) {
joined_r0x000140045c7a:
    uStack_50 = uVar1;
    if ((uVar5 != 0) && (uVar6 != 0)) {
      uStack_90._4_4_ = (undefined4)(uStack_90 >> 0x20);
      uVar2 = uStack_90._4_4_;
      uStack_50._4_4_ = (undefined4)(uVar1 >> 0x20);
      uVar3 = uStack_50._4_4_;
      uVar4 = (**(code **)(param_3 + 0x18))(*(undefined8 *)(param_3 + 0x10),uVar2,uVar5,uVar3,uVar6)
      ;
      uVar5 = (ulonglong)uVar4;
      goto LAB_140045ca6;
    }
  }
  else if ((uStack_50 & 1) == 0) {
    uVar6 = FUN_140033110(&local_58,bVar7);
    uVar1 = uStack_50;
    goto joined_r0x000140045c7a;
  }
  uVar5 = 0;
  if (param_4 != (undefined1 *)0x0) {
    *param_4 = 7;
  }
LAB_140045ca6:
  if (((uStack_90 & 0x2400) != 0) || (local_78 != 0)) {
    FUN_140032b50((longlong *)&local_98);
  }
  if (((uStack_50 & 0x2400) != 0) || (local_38 != 0)) {
    FUN_140032b50((longlong *)&local_58);
  }
  return uVar5;
}

