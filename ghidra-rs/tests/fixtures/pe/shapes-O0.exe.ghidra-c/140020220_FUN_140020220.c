
/* WARNING: Removing unreachable block (ram,0x000140020284) */

undefined8 FUN_140020220(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  uVar1 = *param_1;
  uVar2 = param_1[1];
  uVar3 = param_2[1];
  uVar7 = uVar2 & 0x7fffffffffffffff;
  uVar6 = uVar3 & 0x7fffffffffffffff;
  uVar4 = *param_2;
  if ((0x7fff000000000000 < uVar6 || 0x7fff000000000000 - uVar6 < (ulonglong)(uVar4 != 0)) ||
      (0x7fff000000000000 < uVar7 || 0x7fff000000000000 - uVar7 < (ulonglong)(uVar1 != 0))) {
    return 1;
  }
  if ((uVar6 == 0 && uVar7 == 0) && (uVar4 == 0 && uVar1 == 0)) {
    puVar5 = &DAT_140033328;
    goto LAB_1400202ca;
  }
  if ((longlong)(uVar3 & uVar2) < 0) {
    if ((SBORROW8(uVar3,uVar2) != SBORROW8(uVar3 - uVar2,(ulonglong)(uVar4 < uVar1))) ==
        (longlong)((uVar3 - uVar2) - (ulonglong)(uVar4 < uVar1)) < 0) goto LAB_1400202dc;
  }
  else if ((SBORROW8(uVar2,uVar3) != SBORROW8(uVar2 - uVar3,(ulonglong)(uVar1 < uVar4))) ==
           (longlong)((uVar2 - uVar3) - (ulonglong)(uVar1 < uVar4)) < 0) {
LAB_1400202dc:
    puVar5 = &DAT_140033348;
    if (uVar2 == uVar3 && uVar1 == uVar4) {
      puVar5 = &DAT_140033328;
    }
    if ((*(byte *)(puVar5 + 1) & 1) == 0) {
      return 1;
    }
    goto LAB_1400202ca;
  }
  puVar5 = &DAT_140033338;
LAB_1400202ca:
  return *puVar5;
}

