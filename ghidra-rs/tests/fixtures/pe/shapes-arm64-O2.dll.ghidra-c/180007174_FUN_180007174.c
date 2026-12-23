
undefined1  [16] FUN_180007174(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  bool bVar3;
  uint uVar4;
  ulonglong uVar5;
  undefined1 auVar6 [16];
  
  uVar4 = (ushort)(param_2 >> 0x30) & 0x7fff;
  if (uVar4 < 0x406f) {
    uVar1 = uVar4 - 0x3fef;
    if (uVar4 < 0x3fff) {
      uVar1 = 1;
    }
    uVar5 = 0xffffffffffffffff >> ((ulonglong)uVar1 & 0x3f);
    bVar3 = (uVar1 & 0x40) == 0;
    uVar2 = 0;
    if (bVar3) {
      uVar2 = uVar5;
    }
    if (bVar3) {
      uVar5 = -2L << ((ulonglong)~uVar1 & 0x3f) | uVar5;
    }
    if ((uVar5 & param_1) != 0 || (uVar2 & param_2) != 0) {
      FUN_18001bdf8(param_1,param_2,0,0x4077000000000000);
      param_1 = param_1 & (uVar5 ^ 0xffffffffffffffff);
      param_2 = param_2 & (uVar2 ^ 0xffffffffffffffff);
    }
  }
  auVar6._8_8_ = param_2;
  auVar6._0_8_ = param_1;
  return auVar6;
}

