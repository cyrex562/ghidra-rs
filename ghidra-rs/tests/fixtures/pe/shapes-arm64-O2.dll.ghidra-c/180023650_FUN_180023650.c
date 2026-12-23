
undefined1  [16]
FUN_180023650(ulonglong param_1,longlong param_2,ulonglong param_3,longlong param_4)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 auVar5 [16];
  
  uVar2 = (uint)(param_3 >> 0x20);
  uVar3 = (param_3 & 0xffffffff) * (param_1 & 0xffffffff);
  uVar4 = (uVar3 >> 0x20) + (param_3 & 0xffffffff) * (param_1 >> 0x20);
  uVar1 = (ulonglong)uVar2 * (param_1 & 0xffffffff) + (uVar4 & 0xffffffff);
  auVar5._8_8_ = param_2 * param_3 + param_4 * param_1 + (ulonglong)uVar2 * (param_1 >> 0x20) +
                 (uVar4 >> 0x20) + (uVar1 >> 0x20);
  auVar5._0_8_ = uVar3 & 0xffffffff | uVar1 << 0x20;
  return auVar5;
}

