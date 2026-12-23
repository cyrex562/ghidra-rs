
int FUN_140032510(longlong param_1,undefined8 param_2,undefined8 *param_3,uint param_4,
                 undefined8 param_5)

{
  int iVar1;
  int iVar2;
  undefined1 (*pauVar3) [16];
  
  iVar2 = *(int *)(param_1 + 4);
  pauVar3 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar2);
  if (pauVar3 == (undefined1 (*) [16])0x0) {
    iVar2 = 7;
    pauVar3 = (undefined1 (*) [16])0x0;
  }
  else {
    FUN_1400d1de0(pauVar3,0,(longlong)iVar2);
    iVar1 = (**(code **)(param_1 + 0x28))(param_1,param_2,pauVar3,param_4 & 0x7f7f,param_5);
    iVar2 = 0;
    if (iVar1 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(pauVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar3);
      pauVar3 = (undefined1 (*) [16])0x0;
      iVar2 = iVar1;
    }
  }
  *param_3 = pauVar3;
  return iVar2;
}

