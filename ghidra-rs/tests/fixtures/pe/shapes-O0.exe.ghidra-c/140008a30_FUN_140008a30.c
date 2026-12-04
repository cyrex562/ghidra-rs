
undefined8 FUN_140008a30(ulonglong *param_1)

{
  ulonglong uVar1;
  ushort uVar2;
  ulonglong uVar3;
  byte bVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined4 local_78;
  undefined4 uStack_74;
  undefined4 uStack_70;
  undefined4 uStack_6c;
  ulonglong local_68 [2];
  undefined4 local_58;
  undefined4 uStack_54;
  undefined4 uStack_50;
  undefined4 uStack_4c;
  undefined4 local_48;
  undefined4 uStack_44;
  
  local_48 = (undefined4)*param_1;
  uStack_44 = *(undefined4 *)((longlong)param_1 + 4);
  uVar7 = *param_1;
  uStack_70 = (undefined4)param_1[1];
  uStack_6c = *(undefined4 *)((longlong)param_1 + 0xc);
  uVar1 = param_1[1];
  uVar2 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  if (uVar2 < 0x406f) {
    bVar4 = 1;
    if (0x3ffe < uVar2) {
      bVar4 = (char)uVar2 + 0x11;
    }
    uVar6 = 0xffffffffffffffff;
    uVar3 = 0xffffffffffffffff >> (bVar4 & 0x3f);
    if ((bVar4 & 0x40) == 0) {
      uVar5 = uVar3;
    }
    else {
      uVar5 = 0;
      uVar6 = uVar3;
    }
    if ((uVar6 & uVar7) != 0 || (uVar5 & uVar1) != 0) {
      local_68[0] = 0;
      local_68[1] = 0x4077000000000000;
      local_78 = local_48;
      uStack_74 = uStack_44;
      local_58 = local_48;
      uStack_54 = uStack_44;
      uStack_50 = uStack_70;
      uStack_4c = uStack_6c;
      FUN_14001ffb0((ulonglong *)&local_78,local_68);
      uVar7 = ~uVar6 & uVar7;
      local_48 = (undefined4)uVar7;
      uStack_44 = (undefined4)(uVar7 >> 0x20);
    }
  }
  return CONCAT44(uStack_44,local_48);
}

