
undefined8 pragmaVtabOpen(undefined8 param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  iVar1 = sqlite3_initialize();
  if ((iVar1 == 0) && (puVar3 = (undefined8 *)sqlite3Malloc(0x28), puVar3 != (undefined8 *)0x0)) {
    uVar2 = 0;
    *puVar3 = param_1;
    puVar3[4] = 0;
    puVar3[3] = 0;
    puVar3[2] = 0;
    puVar3[1] = 0;
    *param_2 = puVar3;
  }
  else {
    uVar2 = 7;
  }
  return uVar2;
}

