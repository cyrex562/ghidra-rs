
void FUN_14007c630(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  
  if ((*(longlong *)(*param_1 + 0x178) != 0) && (*(longlong *)(param_2 + 0x50) == 0)) {
    do {
      lVar1 = param_2;
      param_2 = *(longlong *)(lVar1 + 0x58);
    } while (param_2 != 0);
    lVar1 = *(longlong *)(lVar1 + 0x68);
    if (lVar1 != 0) {
      *(undefined8 *)(*param_1 + 0x178) = *(undefined8 *)(lVar1 + 8);
      return;
    }
  }
  return;
}

