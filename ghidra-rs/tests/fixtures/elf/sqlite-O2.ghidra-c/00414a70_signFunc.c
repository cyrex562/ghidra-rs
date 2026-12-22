
void signFunc(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  ushort uVar2;
  double *pdVar3;
  ulong *puVar4;
  ulong uVar5;
  double dVar6;
  
  pdVar3 = (double *)*param_3;
  uVar2 = *(ushort *)(pdVar3 + 1);
  bVar1 = aType_70[uVar2 & 0x3f];
  if (bVar1 == 3) {
    applyNumericAffinity(pdVar3);
    uVar2 = *(ushort *)(pdVar3 + 1);
    bVar1 = aType_70[uVar2 & 0x3f];
  }
  if (1 < bVar1 - 1) {
    return;
  }
  if ((uVar2 & 8) == 0) {
    if ((uVar2 & 0x24) != 0) {
      dVar6 = (double)(long)*pdVar3;
      goto LAB_00414b29;
    }
    uVar5 = 0;
    if ((uVar2 & 0x12) != 0) {
      dVar6 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar3 + 10),
                                          *(undefined4 *)((long)pdVar3 + 0xc),pdVar3[2]);
      goto LAB_00414b29;
    }
  }
  else {
    dVar6 = *pdVar3;
LAB_00414b29:
    uVar5 = 0xffffffffffffffff;
    if (0.0 <= dVar6) {
      puVar4 = (ulong *)*param_1;
      uVar5 = (ulong)(0.0 < dVar6);
      bVar1 = *(byte *)((long)puVar4 + 9);
      goto joined_r0x00414b4b;
    }
  }
  puVar4 = (ulong *)*param_1;
  bVar1 = *(byte *)((long)puVar4 + 9);
joined_r0x00414b4b:
  if ((bVar1 & 0x24) == 0) {
    *puVar4 = uVar5;
    *(undefined2 *)(puVar4 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

