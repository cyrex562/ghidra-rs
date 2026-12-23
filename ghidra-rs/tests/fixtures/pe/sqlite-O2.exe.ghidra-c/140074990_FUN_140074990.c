
void FUN_140074990(longlong *param_1,longlong *param_2,undefined4 param_3)

{
  longlong lVar1;
  longlong lVar2;
  
  if (*(char *)(*param_1 + 99) == '\0') {
    lVar1 = param_1[0x12];
    lVar2 = param_1[0x13];
    *(char *)(lVar1 + -0x17 + (longlong)(int)lVar2 * 0x18) = (char)param_3;
    *(longlong **)(lVar1 + -8 + (longlong)(int)lVar2 * 0x18) = param_2;
    return;
  }
  FUN_14002fc30(*param_1,param_3,param_2);
  return;
}

