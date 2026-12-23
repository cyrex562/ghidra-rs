
void FUN_1400bfea0(longlong *param_1)

{
  longlong lVar1;
  longlong *plVar2;
  
  lVar1 = *param_1;
  plVar2 = *(longlong **)(*(longlong *)(lVar1 + 0x20) + 0x28);
  if (plVar2 != (longlong *)0x0) {
    if ((*(char *)(lVar1 + 0x61) != '\0') && ((char)plVar2[2] == '\0')) {
      FUN_140032110(plVar2);
      *(undefined8 *)(*(longlong *)(lVar1 + 0x20) + 0x28) = 0;
      FUN_14000b960(lVar1);
      return;
    }
    FUN_1400117e0(param_1);
  }
  return;
}

