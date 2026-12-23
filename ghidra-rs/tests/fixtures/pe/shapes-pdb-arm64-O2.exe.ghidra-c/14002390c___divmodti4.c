
ulong128 __divmodti4(ulong128 param_1,ulong128 param_2,ulong128 *param_3)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  uVar7 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  uVar6 = (ulonglong)param_2;
  uVar4 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar3 = (ulonglong)param_1;
  uVar10 = (longlong)uVar4 >> 0x3f;
  uVar9 = (longlong)uVar7 >> 0x3f;
  auVar11._8_8_ = (uVar4 ^ uVar10) - (uVar10 + ((uVar3 ^ uVar10) < uVar10));
  auVar12._8_8_ = (uVar7 ^ uVar9) - (uVar9 + ((uVar6 ^ uVar9) < uVar9));
  auVar11._0_8_ = (uVar3 ^ uVar10) - uVar10;
  auVar12._0_8_ = (uVar6 ^ uVar9) - uVar9;
  auVar11 = (undefined1  [16])udivmod__func_186((ulong128)auVar11,(ulong128)auVar12,(ulong128 *)0x0)
  ;
  uVar10 = (longlong)(uVar7 ^ uVar4) >> 0x3f;
  uVar8 = auVar11._0_8_ ^ uVar10;
  uVar9 = uVar8 - uVar10;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar9;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar6;
  lVar5 = (auVar11._8_8_ ^ uVar10) - (uVar10 + (uVar8 < uVar10));
  *(ulonglong *)param_3 = uVar3 - uVar9 * uVar6;
  *(ulonglong *)((longlong)param_3 + 8) =
       uVar4 - (SUB168(auVar1 * auVar2,8) + uVar9 * uVar7 + lVar5 * uVar6 +
               (ulonglong)(uVar3 < uVar9 * uVar6));
  return CONCAT88(lVar5,uVar9);
}

