
void nullifFunc(long *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  ushort uVar2;
  int iVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  undefined8 uVar7;
  
  iVar3 = sqlite3MemCompare(*param_3,param_3[1],
                            *(undefined8 *)
                             (*(long *)(param_1[3] + 0x90) + (long)(int)param_1[4] * 0x18 + -8));
  if (iVar3 != 0) {
    puVar5 = (undefined8 *)*param_1;
    puVar6 = (undefined8 *)*param_3;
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
      return;
    }
  }
  return;
}

