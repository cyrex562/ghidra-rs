
undefined1 (*) [16]
FUN_140004f20(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 (*pauVar1) [16];
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar3 = param_1 + 0xafU & 0xfffffffffffffff0;
  uVar2 = uVar3;
  pauVar1 = (undefined1 (*) [16])FUN_1400363e0(uVar3);
  if (pauVar1 == (undefined1 (*) [16])0x0) {
                    /* WARNING: Subroutine does not return */
    FUN_1400030f0(uVar2,param_2,param_3,param_4);
  }
  FUN_14000f280(pauVar1,0,uVar3);
  return pauVar1 + 10;
}

