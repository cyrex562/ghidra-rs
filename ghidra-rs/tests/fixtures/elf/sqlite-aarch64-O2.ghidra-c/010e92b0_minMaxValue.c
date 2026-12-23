
void minMaxValue(long *param_1)

{
  ushort uVar1;
  ushort uVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    puVar3 = (undefined8 *)createAggContext(param_1,0);
  }
  else {
    puVar3 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if ((puVar3 != (undefined8 *)0x0) && (*(short *)(puVar3 + 1) != 0)) {
    puVar5 = (undefined8 *)*param_1;
    if ((*(ushort *)(puVar5 + 1) & 0x2400) != 0) {
      vdbeMemClearExternAndSetNull(puVar5);
    }
    uVar6 = *puVar3;
    uVar4 = puVar3[2];
    puVar5[1] = puVar3[1];
    *puVar5 = uVar6;
    uVar2 = *(ushort *)(puVar5 + 1);
    puVar5[2] = uVar4;
    uVar1 = uVar2 & 0xfbff;
    *(ushort *)(puVar5 + 1) = uVar1;
    if (((uVar2 & 0x12) != 0) && ((*(ushort *)(puVar3 + 1) >> 0xb & 1) == 0)) {
      *(ushort *)(puVar5 + 1) = uVar1 | 0x1000;
      sqlite3VdbeMemMakeWriteable(puVar5);
      return;
    }
  }
  return;
}

