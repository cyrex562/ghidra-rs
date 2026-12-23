
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_1400220b0(longlong *param_1,longlong param_2)

{
  char cVar1;
  ulonglong *puVar2;
  longlong lVar3;
  longlong *plVar4;
  uint uVar5;
  int iVar6;
  ulonglong *puVar7;
  longlong lVar8;
  code *pcVar9;
  int local_34;
  
  puVar2 = (ulonglong *)param_1[0x22];
  if (DAT_14011ea70 != (code *)0x0) {
    (*DAT_14011ea70)();
  }
  lVar8 = param_1[0x15];
  while (lVar8 != 0) {
    lVar3 = *(longlong *)(lVar8 + 0x20);
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(lVar8);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar8);
    lVar8 = lVar3;
  }
  *(undefined1 *)(param_1 + 1) = 0;
  if ((param_2 == 0) || ((*(byte *)(param_2 + 0x31) & 8) != 0)) {
LAB_140022172:
    puVar7 = (ulonglong *)0x0;
  }
  else {
    local_34 = 0;
    if (((char)param_1[2] == '\0') && ((int)param_1[4] != 0)) {
      lVar8 = *(longlong *)param_1[9];
      if (((lVar8 != 0) &&
          (iVar6 = (**(code **)(lVar8 + 0x50))((longlong *)param_1[9],0x14,&local_34), iVar6 != 0xc)
          ) && (iVar6 != 0 || local_34 != 0)) goto LAB_140022172;
    }
    puVar7 = puVar2;
  }
  FUN_1400299f0((longlong *)param_1[0x24],param_2,(uint)*(byte *)((longlong)param_1 + 0xf),
                *(uint *)(param_1 + 0x18),(longlong)puVar7);
  param_1[0x24] = 0;
  *(int *)((longlong)param_1 + 0x84) = *(int *)((longlong)param_1 + 0x84) + 1;
  for (lVar8 = param_1[0xe]; lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 0x40)) {
    *(undefined4 *)(lVar8 + 0x18) = 1;
  }
  FUN_140028b40((undefined8 *)param_1[0x23],0);
  if (*(char *)((longlong)param_1 + 0x13) != '\0') goto LAB_1400221d8;
  lVar8 = *(longlong *)param_1[10];
  if (lVar8 != 0) {
    if (*(char *)((longlong)param_1 + 0xb) == '\0') {
      uVar5 = (**(code **)(lVar8 + 0x28))();
      if (uVar5 == 0) {
        lVar8 = *(longlong *)param_1[10];
        goto LAB_140022290;
      }
    }
    else {
LAB_140022290:
      uVar5 = (**(code **)(lVar8 + 0x30))();
    }
    if (((char)uVar5 == '\r') || ((uVar5 & 0xff) == 10)) {
      *(uint *)(param_1 + 6) = uVar5;
      *(undefined1 *)((longlong)param_1 + 0x15) = 6;
      if (uVar5 == 0) {
        if (*(char *)((longlong)param_1 + 0x1b) == '\0') {
          pcVar9 = FUN_140026150;
        }
        else {
          pcVar9 = FUN_140025ef0;
        }
      }
      else {
        pcVar9 = FUN_140025ee0;
      }
      param_1[0x21] = (longlong)pcVar9;
    }
  }
  cVar1 = *(char *)((longlong)param_1 + 0x15);
  if (cVar1 != '\0') {
    if (cVar1 == '\x01') {
      if ((char)param_1[1] == '\0') {
        FUN_140026790(param_1,0,0);
      }
    }
    else if (cVar1 != '\x06') {
      if (DAT_14011ea70 != (code *)0x0) {
        (*DAT_14011ea70)();
      }
      FUN_140026690(param_1);
      if (DAT_14011ea78 != (code *)0x0) {
        (*DAT_14011ea78)();
      }
    }
  }
LAB_1400221d8:
  FUN_140026d50((longlong)param_1);
  if (DAT_14011ea78 != (code *)0x0) {
    (*DAT_14011ea78)();
  }
  plVar4 = (longlong *)param_1[10];
  if (*plVar4 != 0) {
    (**(code **)(*plVar4 + 8))(plVar4);
    *plVar4 = 0;
  }
  plVar4 = (longlong *)param_1[9];
  if (*plVar4 != 0) {
    (**(code **)(*plVar4 + 8))(plVar4);
    *plVar4 = 0;
  }
  if (puVar2 != (ulonglong *)0x0) {
    if ((puVar2 < DAT_14011eb00) || (DAT_14011eb08 <= puVar2)) {
      iVar6 = (*DAT_14011ca60)(puVar2);
      _DAT_14011e7b0 = _DAT_14011e7b0 - iVar6;
      if (DAT_14011ca28 != 0) {
        iVar6 = (*DAT_14011ca60)(puVar2);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar2);
    }
    else {
      DAT_14011e7a8 = DAT_14011e7a8 + -1;
      *puVar2 = (ulonglong)DAT_14011eb18;
      DAT_14011eb20 = DAT_14011eb20 + 1;
      DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
      DAT_14011eb18 = puVar2;
    }
  }
  (*DAT_14011cb28)(*(undefined8 *)(param_1[0x23] + 0x40));
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(param_1);
  return;
}

