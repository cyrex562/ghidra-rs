
int __ffsti2(ulong128 param_1)

{
  uint uVar1;
  ulonglong uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  bool bVar5;
  longlong lVar6;
  ulonglong uVar7;
  uint uVar8;
  
  uVar7 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  lVar6 = (longlong)param_1;
  if (lVar6 == 0 && uVar7 == 0) {
    return 0;
  }
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar7;
  if (lVar6 != 0) {
    auVar3 = (undefined1  [16])param_1;
  }
  uVar8 = 0x41;
  if (lVar6 != 0) {
    uVar8 = 1;
  }
  bVar5 = auVar3._0_4_ != 0;
  auVar4 = auVar3 >> 0x20;
  if (bVar5) {
    auVar4 = auVar3;
  }
  uVar1 = uVar8 | 0x20;
  if (bVar5) {
    uVar1 = uVar8;
  }
  uVar8 = uVar1 | 0x10;
  auVar3 = auVar4 >> 0x10;
  if ((auVar4._0_8_ & 0xffff) != 0) {
    uVar8 = uVar1;
    auVar3 = auVar4;
  }
  uVar1 = uVar8 | 8;
  auVar4 = auVar3 >> 8;
  if ((auVar3._0_8_ & 0xff) != 0) {
    uVar1 = uVar8;
    auVar4 = auVar3;
  }
  uVar8 = uVar1 + 4;
  auVar3 = auVar4 >> 4;
  if ((auVar4._0_8_ & 0xf) != 0) {
    uVar8 = uVar1;
    auVar3 = auVar4;
  }
  uVar2 = auVar3._0_8_;
  uVar7 = uVar2 >> 2 | auVar3._8_8_ << 0x3e;
  uVar1 = uVar8 + 2;
  if ((uVar2 & 3) != 0) {
    uVar7 = uVar2;
    uVar1 = uVar8;
  }
  uVar8 = ~(uint)uVar7 & 1;
  return ((uVar8 + uVar1) - ((uint)(uVar7 >> uVar8) & 1)) + 1;
}

