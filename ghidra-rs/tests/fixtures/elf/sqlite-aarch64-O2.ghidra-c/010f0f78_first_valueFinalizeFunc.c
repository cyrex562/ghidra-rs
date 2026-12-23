
void first_valueFinalizeFunc(long *param_1)

{
  ushort uVar1;
  ushort uVar2;
  long lVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  undefined8 uVar7;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    lVar3 = createAggContext(param_1,0x10);
  }
  else {
    lVar3 = *(long *)(param_1[2] + 0x10);
  }
  if ((lVar3 != 0) && (puVar6 = *(undefined8 **)(lVar3 + 8), puVar6 != (undefined8 *)0x0)) {
    puVar5 = (undefined8 *)*param_1;
    if ((*(ushort *)(puVar5 + 1) & 0x2400) != 0) {
      vdbeMemClearExternAndSetNull(puVar5);
    }
    uVar7 = *puVar6;
    uVar4 = puVar6[2];
    puVar5[1] = puVar6[1];
    *puVar5 = uVar7;
    uVar2 = *(ushort *)(puVar5 + 1);
    puVar5[2] = uVar4;
    uVar1 = uVar2 & 0xfbff;
    *(ushort *)(puVar5 + 1) = uVar1;
    if (((uVar2 & 0x12) != 0) && ((*(ushort *)(puVar6 + 1) >> 0xb & 1) == 0)) {
      *(ushort *)(puVar5 + 1) = uVar1 | 0x1000;
      sqlite3VdbeMemMakeWriteable(puVar5);
    }
    sqlite3ValueFree(*(undefined8 *)(lVar3 + 8));
    *(undefined8 *)(lVar3 + 8) = 0;
  }
  return;
}

