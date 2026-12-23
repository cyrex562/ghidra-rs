
longlong FUN_140051f20(longlong *param_1,int param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar2 = *param_1;
  if (lVar2 == 0) {
    lVar2 = 0;
  }
  else if (param_2 < 2) {
    *param_1 = *(longlong *)(lVar2 + 8);
    *(undefined8 *)(lVar2 + 8) = 0;
    *(undefined8 *)(lVar2 + 0x10) = 0;
  }
  else {
    lVar2 = FUN_140051f20(param_1,param_2 + -1);
    lVar1 = *param_1;
    if (lVar1 != 0) {
      *(longlong *)(lVar1 + 0x10) = lVar2;
      *param_1 = *(longlong *)(lVar1 + 8);
      lVar2 = FUN_140051f20(param_1,param_2 + -1);
      *(longlong *)(lVar1 + 8) = lVar2;
      lVar2 = lVar1;
    }
  }
  return lVar2;
}

