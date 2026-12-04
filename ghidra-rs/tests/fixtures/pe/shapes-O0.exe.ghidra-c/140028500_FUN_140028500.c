
ulonglong FUN_140028500(ulonglong *param_1,ulonglong *param_2,longlong *param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  
  uVar1 = *param_1;
  uVar2 = param_1[1];
  uVar3 = param_2[1];
  uVar11 = (longlong)uVar2 >> 0x3f;
  uVar9 = (longlong)uVar3 >> 0x3f;
  uVar7 = ((uVar2 ^ uVar11) - uVar11) - (ulonglong)((uVar1 ^ uVar11) < uVar11);
  uVar4 = *param_2;
  uVar9 = FUN_140027dd0((uVar1 ^ uVar11) - uVar11,uVar7,(uVar4 ^ uVar9) - uVar9,
                        ((uVar3 ^ uVar9) - uVar9) - (ulonglong)((uVar4 ^ uVar9) < uVar9),
                        (ulonglong *)0x0);
  uVar10 = (longlong)(uVar3 ^ uVar2) >> 0x3f;
  uVar8 = (uVar9 ^ uVar10) - uVar10;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar8;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar4;
  uVar11 = SUB168(auVar5 * auVar6,0);
  *param_3 = uVar1 - uVar11;
  param_3[1] = (uVar2 - (SUB168(auVar5 * auVar6,8) + uVar3 * uVar8 +
                        (((uVar7 ^ uVar10) - uVar10) - (ulonglong)((uVar9 ^ uVar10) < uVar10)) *
                        uVar4)) - (ulonglong)(uVar1 < uVar11);
  return uVar8;
}

