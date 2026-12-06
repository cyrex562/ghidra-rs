
undefined1  [16] dense_switch(undefined4 param_1,uint param_2,ulong param_3)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  uint uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  
  uVar3 = (uint)param_3;
  switch(param_1) {
  case 0:
    auVar6._0_4_ = param_2 + uVar3;
    auVar6._4_4_ = 0;
    auVar6._8_8_ = param_3;
    return auVar6;
  case 1:
    auVar7._0_4_ = param_2 - uVar3;
    auVar7._4_4_ = 0;
    auVar7._8_8_ = param_3;
    return auVar7;
  case 2:
    auVar8._0_4_ = param_2 * uVar3;
    auVar8._4_4_ = 0;
    auVar8._8_8_ = param_3;
    return auVar8;
  case 3:
    break;
  case 4:
    auVar10._0_4_ = param_2 & uVar3;
    auVar10._4_4_ = 0;
    auVar10._8_8_ = param_3;
    return auVar10;
  case 5:
    auVar11._0_4_ = param_2 | uVar3;
    auVar11._4_4_ = 0;
    auVar11._8_8_ = param_3;
    return auVar11;
  case 6:
    auVar12._0_4_ = param_2 ^ uVar3;
    auVar12._4_4_ = 0;
    auVar12._8_8_ = param_3;
    return auVar12;
  case 7:
    auVar13._8_4_ = uVar3 & 0xf;
    auVar13._0_4_ = param_2 << (sbyte)auVar13._8_4_;
    auVar13._4_4_ = 0;
    auVar13._12_4_ = 0;
    return auVar13;
  case 8:
    auVar14._8_4_ = uVar3 & 0xf;
    auVar14._0_4_ = (int)param_2 >> (sbyte)auVar14._8_4_;
    auVar14._4_4_ = 0;
    auVar14._12_4_ = 0;
    return auVar14;
  case 9:
    auVar4._0_4_ = -param_2;
    auVar4._4_4_ = 0;
    auVar4._8_8_ = param_3;
    return auVar4;
  case 10:
    auVar5._0_4_ = ~param_2;
    auVar5._4_4_ = 0;
    auVar5._8_8_ = param_3;
    return auVar5;
  default:
    auVar1._8_8_ = 0;
    auVar1._0_8_ = param_3;
    return auVar1 << 0x40;
  }
  if (uVar3 == 0) {
    auVar2._8_8_ = 0;
    auVar2._0_8_ = param_3;
    return auVar2 << 0x40;
  }
  auVar9._0_8_ = (long)(int)param_2 / (long)(int)uVar3 & 0xffffffff;
  auVar9._8_8_ = (long)(int)param_2 % (long)(int)uVar3 & 0xffffffff;
  return auVar9;
}

