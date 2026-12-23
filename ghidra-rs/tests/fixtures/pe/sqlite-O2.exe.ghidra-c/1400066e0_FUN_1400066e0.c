
undefined1 (*) [16]
FUN_1400066e0(undefined8 param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  int iVar1;
  undefined8 uVar2;
  undefined1 (*pauVar3) [16];
  
  uVar2 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar2 == 0) {
    iVar1 = (*(code *)PTR_AreFileApisANSI_14011c008)();
    pauVar3 = FUN_140006720(param_1,iVar1);
    return pauVar3;
  }
  return (undefined1 (*) [16])0x0;
}

