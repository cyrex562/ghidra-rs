
undefined1 (*) [16]
FUN_140078a50(longlong param_1,undefined1 (*param_2) [16],undefined4 param_3,char *param_4)

{
  longlong lVar1;
  longlong *plVar2;
  code *pcVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  int iVar12;
  uint uVar13;
  longlong *plVar14;
  undefined1 (*pauVar15) [16];
  ulonglong uVar16;
  undefined8 local_38;
  undefined8 local_30;
  
  local_38 = 0;
  local_30 = 0;
  if ((((param_4 == (char *)0x0) || (*param_4 != -0x5a)) ||
      (lVar1 = *(longlong *)(param_4 + 0x40), lVar1 == 0)) || (*(char *)(lVar1 + 0x3f) != '\x01')) {
    return param_2;
  }
  plVar14 = (longlong *)(lVar1 + 0x50);
  do {
    plVar2 = (longlong *)*plVar14;
    plVar14 = plVar2 + 5;
  } while (*plVar2 != param_1);
  pcVar3 = *(code **)(*(longlong *)plVar2[2] + 0x90);
  if (pcVar3 == (code *)0x0) {
    return param_2;
  }
  iVar12 = (*pcVar3)((longlong *)plVar2[2],param_3,*(undefined8 *)(param_2[3] + 8),&local_38,
                     &local_30);
  if (iVar12 == 0) {
    return param_2;
  }
  if (*(longlong *)(param_2[3] + 8) == 0) {
    uVar16 = 0x49;
  }
  else {
    uVar13 = FUN_1400d1d60(*(longlong *)(param_2[3] + 8));
    uVar16 = (ulonglong)(uVar13 & 0x3fffffff) + 0x49;
  }
  if (param_1 == 0) {
    pauVar15 = (undefined1 (*) [16])FUN_140002c10(uVar16);
  }
  else {
    pauVar15 = (undefined1 (*) [16])FUN_14001cfd0(param_1,uVar16);
  }
  if (pauVar15 == (undefined1 (*) [16])0x0) {
    return param_2;
  }
  FUN_1400d1de0(pauVar15,0,uVar16);
  uVar5 = *(undefined8 *)*param_2;
  uVar6 = *(undefined8 *)(*param_2 + 8);
  uVar7 = *(undefined8 *)param_2[1];
  uVar8 = *(undefined8 *)(param_2[1] + 8);
  uVar9 = *(undefined8 *)param_2[2];
  uVar10 = *(undefined8 *)(param_2[2] + 8);
  uVar11 = *(undefined8 *)(param_2[3] + 8);
  *(undefined8 *)pauVar15[3] = *(undefined8 *)param_2[3];
  *(undefined8 *)(pauVar15[3] + 8) = uVar11;
  *(undefined8 *)*pauVar15 = uVar5;
  *(undefined8 *)(*pauVar15 + 8) = uVar6;
  *(undefined8 *)pauVar15[1] = uVar7;
  *(undefined8 *)(pauVar15[1] + 8) = uVar8;
  *(undefined8 *)pauVar15[2] = uVar9;
  *(undefined8 *)(pauVar15[2] + 8) = uVar10;
  *(undefined8 *)pauVar15[4] = *(undefined8 *)param_2[4];
  *(undefined1 **)(pauVar15[3] + 8) = pauVar15[4] + 8;
  puVar4 = *(undefined8 **)(param_2[3] + 8);
  if (puVar4 == (undefined8 *)0x0) {
    uVar16 = 1;
  }
  else {
    uVar13 = FUN_1400d1d60((longlong)puVar4);
    uVar16 = (ulonglong)(uVar13 & 0x3fffffff) + 1;
  }
  FUN_1400d2d90((undefined8 *)(pauVar15[4] + 8),puVar4,uVar16);
  *(undefined8 *)(pauVar15[1] + 8) = local_38;
  *(undefined8 *)(*pauVar15 + 8) = local_30;
  (*pauVar15)[4] = (*pauVar15)[4] | 0x10;
  return pauVar15;
}

