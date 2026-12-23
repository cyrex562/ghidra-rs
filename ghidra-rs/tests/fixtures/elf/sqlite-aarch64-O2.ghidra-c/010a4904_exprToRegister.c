
void exprToRegister(undefined1 *param_1,undefined4 param_2)

{
  undefined1 uVar1;
  undefined8 *puVar2;
  
  while( true ) {
    if (param_1 == (undefined1 *)0x0) {
      return;
    }
    if ((*(uint *)(param_1 + 4) & 0x41000) == 0) break;
    if ((*(uint *)(param_1 + 4) >> 0x12 & 1) == 0) {
      puVar2 = (undefined8 *)(param_1 + 0x10);
    }
    else {
      puVar2 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
    }
    param_1 = (undefined1 *)*puVar2;
  }
  uVar1 = *param_1;
  *(undefined4 *)(param_1 + 0x2c) = param_2;
  *param_1 = 0xaf;
  param_1[2] = uVar1;
  return;
}

