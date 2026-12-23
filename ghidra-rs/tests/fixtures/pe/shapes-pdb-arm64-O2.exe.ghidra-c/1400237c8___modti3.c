
ulong128 __modti3(ulong128 param_1,ulong128 param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  ulonglong local_30;
  ulonglong uStack_28;
  
  uVar2 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  uVar1 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar6 = (longlong)uVar1 >> 0x3f;
  uVar3 = (longlong)uVar2 >> 0x3f;
  uVar4 = (ulonglong)param_1 ^ uVar6;
  uVar5 = (ulonglong)param_2 ^ uVar3;
  auVar7._8_8_ = (uVar1 ^ uVar6) - (uVar6 + (uVar4 < uVar6));
  auVar8._8_8_ = (uVar2 ^ uVar3) - (uVar3 + (uVar5 < uVar3));
  auVar7._0_8_ = uVar4 - uVar6;
  auVar8._0_8_ = uVar5 - uVar3;
  udivmod__func_186((ulong128)auVar7,(ulong128)auVar8,(ulong128 *)&local_30);
  return CONCAT88((uStack_28 ^ uVar6) - (uVar6 + ((local_30 ^ uVar6) < uVar6)),
                  (local_30 ^ uVar6) - uVar6);
}

