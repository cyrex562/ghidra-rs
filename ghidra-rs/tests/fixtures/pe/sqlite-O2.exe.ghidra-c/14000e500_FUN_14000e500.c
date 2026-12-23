
undefined1 (*) [16] FUN_14000e500(longlong param_1,ulonglong param_2)

{
  undefined1 (*pauVar1) [16];
  
  if (param_1 == 0) {
    pauVar1 = (undefined1 (*) [16])FUN_140002c10(param_2);
  }
  else {
    pauVar1 = (undefined1 (*) [16])FUN_14001cfd0(param_1,param_2);
  }
  if (pauVar1 != (undefined1 (*) [16])0x0) {
    FUN_1400d1de0(pauVar1,0,param_2);
  }
  return pauVar1;
}

