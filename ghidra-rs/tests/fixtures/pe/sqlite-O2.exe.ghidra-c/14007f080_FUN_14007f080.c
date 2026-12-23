
void FUN_14007f080(longlong *param_1,int param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  if (*(char *)(*param_1 + 99) == '\0') {
    lVar1 = param_1[0x12];
    lVar2 = (longlong)param_2;
    FUN_14002fc30(*param_1,(int)*(char *)(lVar1 + 1 + lVar2 * 0x18),
                  *(longlong **)(lVar1 + 0x10 + lVar2 * 0x18));
    *(undefined8 *)(lVar1 + 0x10 + lVar2 * 0x18) = 0;
    *(undefined2 *)(lVar1 + lVar2 * 0x18) = 0xb3;
  }
  return;
}

