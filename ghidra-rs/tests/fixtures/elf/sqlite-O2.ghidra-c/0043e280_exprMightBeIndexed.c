
undefined8
exprMightBeIndexed(undefined8 param_1,ulong param_2,undefined8 *param_3,char *param_4,int param_5)

{
  char cVar1;
  undefined8 uVar2;
  
  cVar1 = *param_4;
  if (cVar1 == -0x50) {
    if (3 < param_5 - 0x36U) goto LAB_0043e28b;
    param_4 = *(char **)(*(long *)(param_4 + 0x20) + 8);
    cVar1 = *param_4;
  }
  if (cVar1 == -0x5a) {
    *param_3 = CONCAT44((int)*(short *)(param_4 + 0x30),*(undefined4 *)(param_4 + 0x2c));
    return 1;
  }
LAB_0043e28b:
  if (param_2 == 0) {
    return 0;
  }
  if ((param_2 - 1 & param_2) == 0) {
    uVar2 = exprMightBeIndexed2();
    return uVar2;
  }
  return 0;
}

