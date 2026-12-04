
void FUN_140002cf0(undefined8 *param_1,undefined8 *param_2)

{
  undefined4 uVar1;
  
  uVar1 = *(undefined4 *)(param_2 + 1);
  *param_1 = *param_2;
  *(ushort *)(param_1 + 1) = (ushort)uVar1 ^ 0x8000;
  return;
}

