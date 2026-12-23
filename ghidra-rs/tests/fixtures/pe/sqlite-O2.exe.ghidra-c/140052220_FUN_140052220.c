
undefined8 FUN_140052220(undefined8 *param_1,int param_2)

{
  longlong lVar1;
  undefined8 uVar2;
  
  lVar1 = param_1[1];
  *(undefined8 *)(lVar1 + 8) = *param_1;
  if (((*(byte *)(lVar1 + 0x28) & 2) == 0) ||
     (uVar2 = 8, (bool)*(char *)(lVar1 + 0x21) == (param_2 != 0))) {
    *(bool *)(lVar1 + 0x21) = param_2 != 0;
    *(bool *)(lVar1 + 0x22) = param_2 == 2;
    uVar2 = 0;
  }
  return uVar2;
}

