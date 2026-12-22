
/* WARNING: Removing unreachable block (ram,0x00474074) */
/* WARNING: Removing unreachable block (ram,0x004741fc) */

bool _Qp_fne(ulonglong *param_1,ulonglong *param_2)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong *plVar8;
  
  uVar6 = param_1[1];
  uVar4 = *param_1;
  uVar2 = uVar4 & 0x7fffffffffffffff;
  bVar1 = uVar2 < 0x7fff000000000001;
  if (uVar2 == 0x7fff000000000000) {
    bVar1 = uVar6 == 0;
  }
  plVar8 = &_L__anon_973093334;
  if (!bVar1) goto LAB_004741d8;
  uVar7 = *param_2;
  uVar5 = param_2[1];
  uVar3 = uVar7 & 0x7fffffffffffffff;
  bVar1 = uVar3 < 0x7fff000000000001;
  if (uVar3 == 0x7fff000000000000) {
    bVar1 = uVar5 == 0;
  }
  if (!bVar1) goto LAB_004741d8;
  if ((uVar5 == 0 && uVar6 == 0) && (uVar3 == 0 && uVar2 == 0)) {
    plVar8 = &_L__anon_973093336;
    goto LAB_004741d8;
  }
  if ((longlong)(uVar7 & uVar4) < 0) {
    bVar1 = (longlong)uVar7 < (longlong)uVar4;
    if (uVar4 == uVar7) {
      bVar1 = uVar5 < uVar6;
    }
    if (!bVar1) goto LAB_004741b8;
  }
  else {
    bVar1 = (longlong)uVar7 <= (longlong)uVar4;
    if (uVar4 == uVar7) {
      bVar1 = uVar5 <= uVar6;
    }
    if (bVar1) {
LAB_004741b8:
      plVar8 = &_L__anon_973093338;
      if (uVar6 == uVar5 && uVar4 == uVar7) {
        plVar8 = &_L__anon_973093336;
      }
      goto LAB_004741d8;
    }
  }
  plVar8 = &_L__anon_973093337;
LAB_004741d8:
  return (*(byte *)(plVar8 + 1) & 1) == 0 || *plVar8 != 0;
}

