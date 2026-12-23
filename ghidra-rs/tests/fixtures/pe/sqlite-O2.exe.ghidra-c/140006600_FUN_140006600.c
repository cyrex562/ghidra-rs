
undefined1 (*) [16]
FUN_140006600(undefined8 param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  int iVar1;
  undefined8 uVar2;
  undefined1 (*pauVar3) [16];
  
  uVar2 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar2 == 0) {
    iVar1 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)(0xfde9,0,param_1,0xffffffff,0,0,0,0);
    if (iVar1 == 0) {
      return (undefined1 (*) [16])0x0;
    }
    pauVar3 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar1);
    if (pauVar3 != (undefined1 (*) [16])0x0) {
      FUN_1400d1de0(pauVar3,0,(longlong)iVar1);
      iVar1 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)
                        (0xfde9,0,param_1,0xffffffff,pauVar3,iVar1,0,0);
      if (iVar1 != 0) {
        return pauVar3;
      }
      if (DAT_14011ca28 != 0) {
        iVar1 = (*DAT_14011ca60)(pauVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar3);
    }
  }
  return (undefined1 (*) [16])0x0;
}

