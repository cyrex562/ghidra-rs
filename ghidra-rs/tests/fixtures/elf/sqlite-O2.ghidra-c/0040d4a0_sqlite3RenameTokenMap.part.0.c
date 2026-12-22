
void sqlite3RenameTokenMap_part_0(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  puVar4 = (undefined8 *)sqlite3DbMallocZero(*param_1,0x20);
  if (puVar4 != (undefined8 *)0x0) {
    uVar2 = *param_3;
    uVar3 = param_3[1];
    uVar1 = param_1[0x31];
    *puVar4 = param_2;
    puVar4[3] = uVar1;
    puVar4[1] = uVar2;
    puVar4[2] = uVar3;
    param_1[0x31] = puVar4;
  }
  return;
}

