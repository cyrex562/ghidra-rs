
/* WARNING: Removing unreachable block (ram,0x002714e8) */
/* WARNING: Removing unreachable block (ram,0x00271640) */
/* WARNING: Removing unreachable block (ram,0x00271660) */
/* WARNING: Removing unreachable block (ram,0x002716cc) */
/* WARNING: Removing unreachable block (ram,0x00271650) */
/* WARNING: Removing unreachable block (ram,0x00271604) */

undefined8 _Qp_cmp(ulonglong *param_1,ulonglong *param_2)

{
  byte bVar1;
  bool bVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong *plVar9;
  
  uVar7 = param_1[1];
  uVar5 = *param_1;
  uVar3 = uVar5 & 0x7fffffffffffffff;
  plVar9 = &_L__anon_973093334;
  bVar2 = uVar3 < 0x7fff000000000001;
  if (uVar3 == 0x7fff000000000000) {
    bVar2 = uVar7 == 0;
  }
  if (bVar2) {
    uVar8 = *param_2;
    uVar6 = param_2[1];
    uVar4 = uVar8 & 0x7fffffffffffffff;
    bVar2 = uVar4 < 0x7fff000000000001;
    if (uVar4 == 0x7fff000000000000) {
      bVar2 = uVar6 == 0;
    }
    if (!bVar2) goto LAB_00271610;
    if ((uVar6 == 0 && uVar7 == 0) && (uVar4 == 0 && uVar3 == 0)) {
      plVar9 = &_L__anon_973093336;
      goto LAB_00271610;
    }
    if ((longlong)(uVar8 & uVar5) < 0) {
      bVar2 = (longlong)uVar8 < (longlong)uVar5;
      if (uVar5 == uVar8) {
        bVar2 = uVar6 < uVar7;
      }
      if (bVar2) goto LAB_002715e8;
    }
    else {
      bVar2 = (longlong)uVar8 <= (longlong)uVar5;
      if (uVar5 == uVar8) {
        bVar2 = uVar6 <= uVar7;
      }
      if (!bVar2) {
LAB_002715e8:
        plVar9 = &_L__anon_973093337;
        goto LAB_00271620;
      }
    }
    plVar9 = &_L__anon_973093338;
    if (uVar7 == uVar6 && uVar5 == uVar8) {
      plVar9 = &_L__anon_973093336;
    }
    bVar1 = *(byte *)(plVar9 + 1);
  }
  else {
LAB_00271610:
    bVar1 = *(byte *)(plVar9 + 1);
  }
  if ((bVar1 & 1) == 0) {
    return 3;
  }
LAB_00271620:
  if (*plVar9 == 1) {
    return 2;
  }
  if (*plVar9 == 0) {
    return 0;
  }
  return 1;
}

