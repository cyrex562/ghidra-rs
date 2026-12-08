
void FUN_140002570(longlong param_1,undefined8 param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = FUN_1400024d0(param_2);
  uVar2 = FUN_1400024d0(*(undefined8 *)(param_1 + 8));
  FUN_140003090(*(undefined8 *)(param_1 + 0x10),uVar2,uVar1);
  *(longlong *)(param_1 + 8) = *(longlong *)(param_1 + 8) + 4;
  return;
}

