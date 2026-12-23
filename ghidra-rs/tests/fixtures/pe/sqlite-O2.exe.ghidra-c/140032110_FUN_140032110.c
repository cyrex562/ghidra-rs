
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140032110(longlong *param_1)

{
  int *piVar1;
  undefined8 *puVar2;
  longlong lVar3;
  longlong lVar4;
  int iVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  
  puVar2 = (undefined8 *)param_1[1];
  puVar2[1] = *param_1;
  FUN_14000c500(param_1,0,0);
  if (*(char *)((longlong)param_1 + 0x11) != '\0') {
    piVar1 = (int *)(puVar2 + 0xd);
    iVar5 = *piVar1;
    *piVar1 = *piVar1 + -1;
    if (*piVar1 != 0 && SBORROW4(iVar5,1) == *piVar1 < 0) goto LAB_1400322b7;
    puVar7 = DAT_14011eb28;
    if (DAT_14011eb28 == puVar2) {
      DAT_14011eb28 = (undefined8 *)puVar2[0xe];
    }
    else {
      do {
        puVar6 = puVar7;
        if (puVar6 == (undefined8 *)0x0) goto LAB_140032186;
        puVar7 = (undefined8 *)puVar6[0xe];
      } while ((undefined8 *)puVar6[0xe] != puVar2);
      puVar6[0xe] = puVar2[0xe];
    }
  }
LAB_140032186:
  FUN_1400220b0((longlong *)*puVar2,*param_1);
  if (((code *)puVar2[10] != (code *)0x0) && (puVar2[9] != 0)) {
    (*(code *)puVar2[10])();
  }
  lVar3 = puVar2[9];
  if (lVar3 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(lVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar3);
  }
  if (puVar2[0x11] != 0) {
    puVar7 = (undefined8 *)(puVar2[0x11] + -4);
    puVar2[0x11] = puVar7;
    if ((puVar7 < DAT_14011eb00) || (DAT_14011eb08 <= puVar7)) {
      iVar5 = (*DAT_14011ca60)(puVar7);
      _DAT_14011e7b0 = _DAT_14011e7b0 - iVar5;
      if (DAT_14011ca28 != 0) {
        iVar5 = (*DAT_14011ca60)(puVar7);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar7);
    }
    else {
      DAT_14011e7a8 = DAT_14011e7a8 + -1;
      *puVar7 = DAT_14011eb18;
      DAT_14011eb20 = DAT_14011eb20 + 1;
      DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
      DAT_14011eb18 = puVar7;
    }
    puVar2[0x11] = 0;
  }
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(puVar2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar2);
LAB_1400322b7:
  lVar3 = param_1[4];
  lVar4 = param_1[5];
  if (lVar4 != 0) {
    *(longlong *)(lVar4 + 0x20) = lVar3;
  }
  if (lVar3 != 0) {
    *(longlong *)(lVar3 + 0x28) = lVar4;
  }
  if (DAT_14011ca28 != 0) {
    iVar5 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400322ff. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

