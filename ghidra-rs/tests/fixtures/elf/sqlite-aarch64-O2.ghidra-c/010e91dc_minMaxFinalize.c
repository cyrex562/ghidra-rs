
void minMaxFinalize(long *param_1)

{
  ushort uVar1;
  ushort uVar2;
  undefined8 *puVar3;
  ushort uVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  undefined8 uVar7;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    puVar3 = (undefined8 *)createAggContext(param_1,0);
  }
  else {
    puVar3 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if (puVar3 != (undefined8 *)0x0) {
    if (*(short *)(puVar3 + 1) != 0) {
      puVar6 = (undefined8 *)*param_1;
      if ((*(ushort *)(puVar6 + 1) & 0x2400) != 0) {
        vdbeMemClearExternAndSetNull(puVar6);
      }
      uVar7 = *puVar3;
      uVar5 = puVar3[2];
      puVar6[1] = puVar3[1];
      *puVar6 = uVar7;
      uVar2 = *(ushort *)(puVar6 + 1);
      puVar6[2] = uVar5;
      uVar1 = uVar2 & 0xfbff;
      *(ushort *)(puVar6 + 1) = uVar1;
      uVar4 = *(ushort *)(puVar3 + 1);
      if (((uVar2 & 0x12) != 0) && ((uVar4 >> 0xb & 1) == 0)) {
        *(ushort *)(puVar6 + 1) = uVar1 | 0x1000;
        sqlite3VdbeMemMakeWriteable(puVar6);
        uVar4 = *(ushort *)(puVar3 + 1);
      }
      if ((uVar4 & 0x2400) != 0) goto LAB_010e9294;
    }
    if (*(int *)(puVar3 + 4) != 0) {
LAB_010e9294:
      vdbeMemClear(puVar3);
      return;
    }
  }
  return;
}

