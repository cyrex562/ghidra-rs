
undefined8 FUN_140006b00(undefined8 param_1,char *param_2,longlong *param_3,longlong param_4)

{
  longlong lVar1;
  int iVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  longlong *plVar5;
  
  uVar3 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar3 != 0) {
    return uVar3;
  }
  if ((int)param_1 == 1) {
    plVar5 = &DAT_14011e950;
  }
  else {
    if ((int)param_1 != 2) {
      return 1;
    }
    plVar5 = &DAT_14011e958;
  }
  if ((param_2 == (char *)0x0) || (*param_2 == '\0')) {
    puVar4 = (undefined8 *)0x0;
  }
  else {
    puVar4 = FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,(double)param_2,param_3,param_4);
    if (puVar4 == (undefined8 *)0x0) {
      return 7;
    }
  }
  lVar1 = *plVar5;
  if (lVar1 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(lVar1);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar1);
  }
  *plVar5 = (longlong)puVar4;
  return 0;
}

