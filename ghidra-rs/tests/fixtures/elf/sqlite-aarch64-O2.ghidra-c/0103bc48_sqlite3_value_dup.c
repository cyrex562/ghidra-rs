
undefined8 * sqlite3_value_dup(undefined8 *param_1)

{
  ushort uVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  
  if (param_1 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  iVar2 = sqlite3_initialize();
  if (iVar2 == 0) {
    puVar3 = (undefined8 *)sqlite3Malloc(0x38);
    if (puVar3 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    puVar3[6] = 0;
    puVar3[3] = 0;
    puVar3[2] = 0;
    puVar3[5] = 0;
    puVar3[4] = 0;
    puVar3[1] = 0;
    *puVar3 = 0;
    uVar6 = param_1[1];
    uVar5 = *param_1;
    uVar4 = param_1[2];
    puVar3[5] = 0;
    puVar3[1] = uVar6;
    *puVar3 = uVar5;
    uVar1 = *(ushort *)(puVar3 + 1);
    puVar3[2] = uVar4;
    *(ushort *)(puVar3 + 1) = uVar1 & 0xfbff;
    if ((uVar1 & 0x12) == 0) {
      return puVar3;
    }
    *(ushort *)(puVar3 + 1) = uVar1 & 0xe3ff | 0x1000;
    iVar2 = sqlite3VdbeMemMakeWriteable();
    if (iVar2 == 0) {
      return puVar3;
    }
    sqlite3ValueFree(puVar3);
  }
  return (undefined8 *)0x0;
}

