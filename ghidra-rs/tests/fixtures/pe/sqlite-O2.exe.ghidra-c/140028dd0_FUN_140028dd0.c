
void FUN_140028dd0(longlong param_1,undefined1 param_2)

{
  char cVar1;
  longlong lVar2;
  
  lVar2 = **(longlong **)(param_1 + 0x48);
  if (lVar2 != 0) {
    if (*(char *)(param_1 + 0x11) == '\0') {
      (**(code **)(lVar2 + 0x40))(*(longlong **)(param_1 + 0x48));
      cVar1 = *(char *)(param_1 + 0x16);
    }
    else {
      cVar1 = *(char *)(param_1 + 0x16);
    }
    if (cVar1 != '\x05') {
      *(undefined1 *)(param_1 + 0x16) = param_2;
    }
  }
  *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
  return;
}

