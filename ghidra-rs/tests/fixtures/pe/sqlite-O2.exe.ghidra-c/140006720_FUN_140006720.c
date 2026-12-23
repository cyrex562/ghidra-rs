
undefined1 (*) [16] FUN_140006720(undefined8 param_1,int param_2)

{
  int iVar1;
  undefined1 (*pauVar2) [16];
  undefined1 (*pauVar3) [16];
  
  iVar1 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)(param_2 == 0,0,param_1,0xffffffff,0,0);
  iVar1 = iVar1 * 2;
  if (iVar1 == 0) {
    return (undefined1 (*) [16])0x0;
  }
  pauVar2 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar1 * 2);
  if (pauVar2 == (undefined1 (*) [16])0x0) {
    return (undefined1 (*) [16])0x0;
  }
  FUN_1400d1de0(pauVar2,0,(longlong)iVar1 * 2);
  iVar1 = (*(code *)PTR_MultiByteToWideChar_14011c4b8)
                    (param_2 == 0,0,param_1,0xffffffff,pauVar2,iVar1);
  if (iVar1 != 0) {
    pauVar3 = (undefined1 (*) [16])0x0;
    iVar1 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)(0xfde9,0,pauVar2,0xffffffff,0,0,0,0);
    if (iVar1 == 0) goto LAB_14000686b;
    pauVar3 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar1);
    if (pauVar3 != (undefined1 (*) [16])0x0) {
      FUN_1400d1de0(pauVar3,0,(longlong)iVar1);
      iVar1 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)
                        (0xfde9,0,pauVar2,0xffffffff,pauVar3,iVar1,0,0);
      if (iVar1 != 0) goto LAB_14000686b;
      if (DAT_14011ca28 != 0) {
        iVar1 = (*DAT_14011ca60)(pauVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar3);
    }
  }
  pauVar3 = (undefined1 (*) [16])0x0;
LAB_14000686b:
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(pauVar2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pauVar2);
  return pauVar3;
}

