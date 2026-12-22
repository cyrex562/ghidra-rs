
/* WARNING: Removing unreachable block (ram,0x0047f360) */
/* WARNING: Removing unreachable block (ram,0x0047f3d0) */
/* WARNING: Removing unreachable block (ram,0x0047f324) */
/* WARNING: Removing unreachable block (ram,0x0047f394) */
/* WARNING: Removing unreachable block (ram,0x0047f344) */

ulonglong __muloti4(ulonglong param_1,ulonglong param_2,longlong param_3,longlong param_4,
                   undefined4 *param_5)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  *param_5 = 0;
  lVar5 = (longlong)param_1 >> 0x3f;
  lVar3 = lVar5;
  uVar4 = param_1;
  __multi3(lVar5,param_1,0,param_4);
  lVar2 = 0;
  __multi3(0,param_2,0,param_4);
  uVar6 = lVar3 + (ulonglong)(uVar4 + lVar2 < uVar4);
  lVar3 = 0;
  __multi3(0,param_2,param_3 >> 0x3f,param_3);
  uVar8 = param_2 + uVar4 + lVar2;
  lVar3 = lVar3 + (ulonglong)(uVar8 < param_2);
  uVar7 = uVar6 + lVar3;
  uVar4 = param_1;
  __multi3(lVar5,param_1,param_3 >> 0x3f,param_3);
  uVar1 = uVar4 + uVar7;
  if (((0x7fffffffffffffff < param_1) && (param_4 == 0 && param_3 == -0x8000000000000000)) ||
     (uVar1 != (longlong)uVar8 >> 0x3f ||
      lVar5 + ((longlong)uVar6 >> 0x3f) + (lVar3 >> 0x3f) + (ulonglong)(uVar7 < uVar6) +
      (ulonglong)(uVar1 < uVar4) != (longlong)uVar8 >> 0x3f)) {
    *param_5 = 1;
  }
  return uVar8;
}

