
void FUN_1400c6900(undefined8 *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  ulonglong *puVar1;
  ulonglong uVar2;
  ulonglong local_18;
  
  FUN_140006080(8,(longlong)&local_18,param_3,param_4);
  uVar2 = -(local_18 & 0x7fffffffffffffff);
  if (-1 < (longlong)local_18) {
    uVar2 = local_18;
  }
  puVar1 = (ulonglong *)*param_1;
  if ((*(byte *)((longlong)puVar1 + 9) & 0x24) == 0) {
    *puVar1 = uVar2;
    *(undefined2 *)(puVar1 + 1) = 4;
  }
  else {
    FUN_140034420((longlong *)puVar1,uVar2);
  }
  return;
}

