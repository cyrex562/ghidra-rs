
void FUN_14004dfb0(longlong *param_1,undefined8 param_2,undefined8 param_3,longlong *param_4)

{
  ulonglong uVar1;
  
  *(longlong *)(param_1[1] + 8) = *param_1;
  uVar1 = FUN_14000c080(param_1,(char *)0x0,param_3,param_4);
  if ((int)uVar1 == 0) {
    FUN_14000bf60(param_1,0);
    return;
  }
  return;
}

