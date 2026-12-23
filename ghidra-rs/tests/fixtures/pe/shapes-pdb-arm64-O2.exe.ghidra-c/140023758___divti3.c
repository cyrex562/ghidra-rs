
ulong128 __divti3(ulong128 param_1,ulong128 param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  
  uVar4 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  uVar3 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar5 = (longlong)uVar3 >> 0x3f;
  uVar6 = (longlong)uVar4 >> 0x3f;
  uVar1 = (ulonglong)param_1 ^ uVar5;
  uVar2 = (ulonglong)param_2 ^ uVar6;
  auVar7._8_8_ = (uVar3 ^ uVar5) - (uVar5 + (uVar1 < uVar5));
  auVar8._8_8_ = (uVar4 ^ uVar6) - (uVar6 + (uVar2 < uVar6));
  auVar7._0_8_ = uVar1 - uVar5;
  auVar8._0_8_ = uVar2 - uVar6;
  auVar7 = (undefined1  [16])udivmod__func_186((ulong128)auVar7,(ulong128)auVar8,(ulong128 *)0x0);
  uVar3 = (longlong)(uVar4 ^ uVar3) >> 0x3f;
  uVar4 = auVar7._0_8_ ^ uVar3;
  return CONCAT88((auVar7._8_8_ ^ uVar3) - (uVar3 + (uVar4 < uVar3)),uVar4 - uVar3);
}

