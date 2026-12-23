
undefined8 FUN_140018ce0(longlong param_1,int param_2,longlong param_3,undefined8 param_4)

{
  undefined1 uVar1;
  longlong lVar2;
  
  lVar2 = 0;
  if (param_2 != 0) {
    lVar2 = param_3;
  }
  uVar1 = (undefined1)param_2;
  if (lVar2 == 0) {
    uVar1 = 0;
  }
  *(undefined1 *)(param_1 + 0x6a) = uVar1;
  *(longlong *)(param_1 + 0xf8) = lVar2;
  *(undefined8 *)(param_1 + 0x100) = param_4;
  return 0;
}

