
void minmaxStep(long *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  ushort uVar2;
  bool bVar3;
  uint uVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  undefined8 *puVar7;
  long lVar8;
  undefined8 uVar9;
  
  puVar7 = (undefined8 *)*param_3;
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    puVar5 = (undefined8 *)createAggContext(param_1,0x38);
  }
  else {
    puVar5 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if (puVar5 == (undefined8 *)0x0) {
    return;
  }
  if ((1L << ((ulong)*(ushort *)(puVar7 + 1) & 0x3f) & 0xaaaaaaaaaaaaaaaaU) == 0) {
    if (*(short *)(puVar5 + 1) == 0) {
      puVar5[5] = *(undefined8 *)(*param_1 + 0x28);
    }
    else {
      lVar8 = *(long *)(param_1[1] + 8);
      uVar4 = sqlite3MemCompare(puVar5,puVar7,
                                *(undefined8 *)
                                 (*(long *)(param_1[3] + 0x90) + (long)(int)param_1[4] * 0x18 + -8))
      ;
      bVar3 = (int)uVar4 < 1;
      if (lVar8 != 0) {
        bVar3 = uVar4 < 0x80000000;
      }
      if (bVar3) goto LAB_010e9144;
      if ((*(ushort *)(puVar5 + 1) & 0x2400) != 0) {
        vdbeMemClearExternAndSetNull(puVar5);
      }
    }
    uVar9 = *puVar7;
    uVar6 = puVar7[2];
    puVar5[1] = puVar7[1];
    *puVar5 = uVar9;
    uVar2 = *(ushort *)(puVar5 + 1);
    puVar5[2] = uVar6;
    uVar1 = uVar2 & 0xfbff;
    *(ushort *)(puVar5 + 1) = uVar1;
    if (((uVar2 & 0x12) != 0) && ((*(ushort *)(puVar7 + 1) >> 0xb & 1) == 0)) {
      *(ushort *)(puVar5 + 1) = uVar1 | 0x1000;
      sqlite3VdbeMemMakeWriteable();
      return;
    }
  }
  else {
    if (*(short *)(puVar5 + 1) == 0) {
      return;
    }
LAB_010e9144:
    *(undefined4 *)((long)param_1 + 0x24) = 0xffffffff;
    *(undefined1 *)(param_1 + 5) = 1;
  }
  return;
}

