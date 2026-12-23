
void minmaxFunc(long *param_1,uint param_2,long *param_3)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  ulong uVar4;
  long lVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  ulong uVar9;
  ulong uVar10;
  undefined8 uVar11;
  
  puVar7 = (undefined8 *)*param_3;
  lVar5 = *(long *)(param_1[1] + 8);
  if ((1L << ((ulong)*(ushort *)(puVar7 + 1) & 0x3f) & 0xaaaaaaaaaaaaaaaaU) == 0) {
    if (1 < (int)param_2) {
      uVar9 = 0;
      uVar10 = 1;
      uVar8 = *(undefined8 *)(*(long *)(param_1[3] + 0x90) + (long)(int)param_1[4] * 0x18 + -8);
      do {
        if ((1L << ((ulong)*(ushort *)(param_3[uVar10] + 8) & 0x3f) & 0xaaaaaaaaaaaaaaaaU) != 0) {
          return;
        }
        uVar3 = sqlite3MemCompare(param_3[uVar9],param_3[uVar10],uVar8);
        uVar4 = uVar10 & 0xffffffff;
        uVar10 = uVar10 + 1;
        if (-1 < (int)(uVar3 ^ -(uint)(lVar5 != 0))) {
          uVar9 = uVar4;
        }
      } while (param_2 != uVar10);
      puVar7 = (undefined8 *)param_3[uVar9];
    }
    puVar6 = (undefined8 *)*param_1;
    if ((*(ushort *)(puVar6 + 1) & 0x2400) != 0) {
      vdbeMemClearExternAndSetNull(puVar6);
    }
    uVar11 = *puVar7;
    uVar8 = puVar7[2];
    puVar6[1] = puVar7[1];
    *puVar6 = uVar11;
    uVar2 = *(ushort *)(puVar6 + 1);
    puVar6[2] = uVar8;
    uVar1 = uVar2 & 0xfbff;
    *(ushort *)(puVar6 + 1) = uVar1;
    if (((uVar2 & 0x12) != 0) && ((*(ushort *)(puVar7 + 1) >> 0xb & 1) == 0)) {
      *(ushort *)(puVar6 + 1) = uVar1 | 0x1000;
      sqlite3VdbeMemMakeWriteable(puVar6);
      return;
    }
  }
  return;
}

