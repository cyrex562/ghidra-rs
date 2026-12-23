
void FUN_14001f4e0(uint param_1,int param_2,longlong param_3)

{
  undefined8 uVar1;
  int iVar2;
  undefined1 (*pauVar3) [16];
  undefined8 local_38;
  
  local_38 = 0;
  iVar2 = (*(code *)PTR_FormatMessageW_14011c170)(0x1300,0,param_1,0,&local_38,0,0);
  if (iVar2 == 0) {
    FUN_140005f30(param_2,param_3,(undefined1 (*) [16])"OsError 0x%lx (%lu)",
                  (double)(ulonglong)param_1);
    return;
  }
  if (DAT_14011ea70 != (code *)0x0) {
    (*DAT_14011ea70)();
  }
  uVar1 = local_38;
  pauVar3 = (undefined1 (*) [16])0x0;
  iVar2 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)(0xfde9,0,local_38,0xffffffff,0,0,0,0);
  if (iVar2 != 0) {
    pauVar3 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar2);
    if (pauVar3 != (undefined1 (*) [16])0x0) {
      FUN_1400d1de0(pauVar3,0,(longlong)iVar2);
      iVar2 = (*(code *)PTR_WideCharToMultiByte_14011c5a8)
                        (0xfde9,0,uVar1,0xffffffff,pauVar3,iVar2,0,0);
      if (iVar2 != 0) goto LAB_14001f5f5;
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(pauVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar3);
    }
    pauVar3 = (undefined1 (*) [16])0x0;
  }
LAB_14001f5f5:
  if (DAT_14011ea78 != (code *)0x0) {
    (*DAT_14011ea78)();
  }
  (*(code *)PTR_LocalFree_14011c458)(local_38);
  FUN_140005f30(param_2,param_3,(undefined1 (*) [16])&DAT_1400fd3c2,(double)pauVar3);
  if (pauVar3 != (undefined1 (*) [16])0x0) {
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(pauVar3);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar3);
  }
  return;
}

