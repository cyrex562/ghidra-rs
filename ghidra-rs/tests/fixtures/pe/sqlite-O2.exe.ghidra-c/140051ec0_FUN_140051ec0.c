
void FUN_140051ec0(longlong param_1,longlong *param_2,longlong *param_3)

{
  longlong lVar1;
  longlong local_28;
  
  do {
    lVar1 = param_1;
    if (*(longlong *)(lVar1 + 0x10) == 0) {
      *param_2 = lVar1;
    }
    else {
      FUN_140051ec0(*(longlong *)(lVar1 + 0x10),param_2,&local_28);
      *(longlong *)(local_28 + 8) = lVar1;
    }
    param_2 = (longlong *)(lVar1 + 8);
    param_1 = *(longlong *)(lVar1 + 8);
  } while (*(longlong *)(lVar1 + 8) != 0);
  *param_3 = lVar1;
  return;
}

