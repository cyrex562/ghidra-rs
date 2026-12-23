
ulonglong FUN_140006bb0(longlong param_1,longlong param_2,longlong *param_3,longlong param_4)

{
  int iVar1;
  undefined1 (*pauVar2) [16];
  ulonglong uVar3;
  undefined8 *puVar4;
  longlong lVar5;
  longlong lVar6;
  longlong *plVar7;
  
  if (param_2 == 0) {
    pauVar2 = (undefined1 (*) [16])0x0;
    lVar5 = param_1;
  }
  else {
    lVar6 = param_2;
    pauVar2 = FUN_140006600(param_2,param_2,param_3,param_4);
    lVar5 = param_2;
    param_2 = lVar6;
    if (pauVar2 == (undefined1 (*) [16])0x0) {
      return 7;
    }
  }
  uVar3 = FUN_1400020d0(lVar5,param_2,param_3,param_4);
  if ((int)uVar3 == 0) {
    if ((int)param_1 == 1) {
      plVar7 = &DAT_14011e950;
      if (pauVar2 == (undefined1 (*) [16])0x0) {
LAB_140006c3b:
        puVar4 = (undefined8 *)0x0;
      }
      else {
LAB_140006c18:
        if ((*pauVar2)[0] == '\0') goto LAB_140006c3b;
        puVar4 = FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,(double)pauVar2,param_3,param_4);
        if (puVar4 == (undefined8 *)0x0) {
          uVar3 = 7;
          goto LAB_140006c7b;
        }
      }
      lVar5 = *plVar7;
      if (lVar5 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar1 = (*DAT_14011ca60)(lVar5);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar5);
      }
      *plVar7 = (longlong)puVar4;
      uVar3 = 0;
    }
    else {
      uVar3 = 1;
      if ((int)param_1 == 2) {
        plVar7 = &DAT_14011e958;
        if (pauVar2 != (undefined1 (*) [16])0x0) goto LAB_140006c18;
        goto LAB_140006c3b;
      }
    }
  }
  if (pauVar2 == (undefined1 (*) [16])0x0) {
    return uVar3;
  }
LAB_140006c7b:
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(pauVar2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar2);
  return uVar3 & 0xffffffff;
}

