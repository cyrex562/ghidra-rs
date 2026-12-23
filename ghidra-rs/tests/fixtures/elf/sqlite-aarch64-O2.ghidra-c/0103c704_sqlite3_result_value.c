
void sqlite3_result_value(long *param_1,undefined8 *param_2)

{
  ushort uVar1;
  ushort uVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  
  puVar4 = (undefined8 *)*param_1;
  if ((*(ushort *)(puVar4 + 1) & 0x2400) != 0) {
    vdbeMemClearExternAndSetNull(puVar4);
  }
  uVar5 = *param_2;
  uVar3 = param_2[2];
  puVar4[1] = param_2[1];
  *puVar4 = uVar5;
  uVar2 = *(ushort *)(puVar4 + 1);
  puVar4[2] = uVar3;
  uVar1 = uVar2 & 0xfbff;
  *(ushort *)(puVar4 + 1) = uVar1;
  if (((uVar2 & 0x12) == 0) || ((*(ushort *)(param_2 + 1) >> 0xb & 1) != 0)) {
    return;
  }
  *(ushort *)(puVar4 + 1) = uVar1 | 0x1000;
  sqlite3VdbeMemMakeWriteable(puVar4);
  return;
}

