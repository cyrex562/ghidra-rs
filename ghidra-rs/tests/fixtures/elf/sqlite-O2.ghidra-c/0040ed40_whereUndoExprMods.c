
void whereUndoExprMods(undefined8 *param_1)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  puVar3 = (undefined8 *)param_1[0xb];
  if (puVar3 == (undefined8 *)0x0) {
    return;
  }
  do {
    param_1[0xb] = *puVar3;
    puVar1 = (undefined8 *)puVar3[1];
    uVar2 = puVar3[3];
    *puVar1 = puVar3[2];
    puVar1[1] = uVar2;
    uVar2 = puVar3[5];
    puVar1[2] = puVar3[4];
    puVar1[3] = uVar2;
    uVar2 = puVar3[7];
    puVar1[4] = puVar3[6];
    puVar1[5] = uVar2;
    uVar2 = puVar3[9];
    puVar1[6] = puVar3[8];
    puVar1[7] = uVar2;
    puVar1[8] = puVar3[10];
    sqlite3DbFreeNN(*(undefined8 *)*param_1);
    puVar3 = (undefined8 *)param_1[0xb];
  } while (puVar3 != (undefined8 *)0x0);
  return;
}

