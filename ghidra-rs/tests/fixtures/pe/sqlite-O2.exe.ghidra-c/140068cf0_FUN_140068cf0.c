
longlong FUN_140068cf0(longlong *param_1,longlong param_2,undefined8 *param_3,int param_4)

{
  longlong lVar1;
  
  if (*(int *)(param_3 + 1) != 0) {
    lVar1 = FUN_140062560(*param_1,0x70,param_3,param_4);
    if (lVar1 != 0) {
      *(longlong *)(lVar1 + 0x10) = param_2;
      *(byte *)(lVar1 + 5) = *(byte *)(lVar1 + 5) | 0x11;
      param_2 = lVar1;
    }
  }
  return param_2;
}

