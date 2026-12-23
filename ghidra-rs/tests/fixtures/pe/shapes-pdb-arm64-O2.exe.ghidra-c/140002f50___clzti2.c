
int __clzti2(ulong128 param_1)

{
  int iVar1;
  bool bVar2;
  bool bVar3;
  undefined1 auVar4 [16];
  ulonglong uVar5;
  int iVar6;
  
  uVar5 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  if (uVar5 != 0) {
    param_1._8_8_ = 0;
    param_1._0_8_ = uVar5;
  }
  iVar1 = 0x80;
  if (uVar5 != 0) {
    iVar1 = 0x40;
  }
  auVar4 = (undefined1  [16])param_1 >> 0x20;
  if (auVar4._0_8_ != 0 || auVar4._8_8_ != 0) {
    iVar1 = iVar1 + -0x20;
    param_1 = (ulong128)auVar4;
  }
  auVar4 = (undefined1  [16])param_1 >> 0x10;
  if (auVar4._0_8_ != 0 || auVar4._8_8_ != 0) {
    iVar1 = iVar1 + -0x10;
    param_1 = (ulong128)auVar4;
  }
  auVar4 = (undefined1  [16])param_1 >> 8;
  if (auVar4._0_8_ != 0 || auVar4._8_8_ != 0) {
    iVar1 = iVar1 + -8;
    param_1 = (ulong128)auVar4;
  }
  auVar4 = (undefined1  [16])param_1 >> 4;
  if (auVar4._0_8_ != 0 || auVar4._8_8_ != 0) {
    iVar1 = iVar1 + -4;
    param_1 = (ulong128)auVar4;
  }
  auVar4 = (undefined1  [16])param_1 >> 2;
  bVar2 = auVar4._0_8_ != 0;
  bVar3 = auVar4._8_8_ != 0;
  if (bVar2 || bVar3) {
    param_1 = (ulong128)auVar4;
  }
  if (bVar2 || bVar3) {
    iVar1 = iVar1 + -2;
  }
  bVar2 = ((ulonglong)param_1 | SUB168(param_1,8)) >> 1 != 0;
  bVar3 = (SUB168(param_1,8) & 1) != 0;
  iVar6 = (int)((ulonglong)param_1 >> 1);
  if (!bVar2 && !bVar3) {
    iVar6 = (int)param_1;
  }
  return (iVar1 - (uint)(bVar2 || bVar3)) - iVar6;
}

