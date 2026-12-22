
void whereOrInsert_isra_0(ushort *param_1,ulong param_2,ushort param_3,ushort param_4)

{
  ushort uVar1;
  ulong *puVar2;
  ushort uVar3;
  ulong *puVar4;
  ulong uVar5;
  
  uVar1 = *param_1;
  if (uVar1 != 0) {
    puVar2 = (ulong *)(param_1 + 4);
    do {
      uVar5 = param_2 & *puVar2;
      if ((short)(ushort)puVar2[1] < (short)param_3) {
LAB_0040aa75:
        if (*puVar2 == uVar5) {
          return;
        }
      }
      else {
        if (param_2 == uVar5) goto LAB_0040aa9f;
        if ((ushort)puVar2[1] == param_3) goto LAB_0040aa75;
      }
      puVar2 = puVar2 + 2;
    } while (puVar2 != (ulong *)(param_1 + (ulong)(uVar1 - 1 & 0xffff) * 8 + 0xc));
    if (2 < uVar1) {
      puVar4 = (ulong *)(param_1 + 0xc);
      puVar2 = (ulong *)(param_1 + 4);
      uVar3 = 1;
      do {
        if ((short)(ushort)puVar4[1] < (short)(ushort)puVar2[1]) {
          puVar2 = puVar4;
        }
        uVar3 = uVar3 + 1;
        puVar4 = puVar4 + 2;
      } while (uVar1 != uVar3);
      if ((short)(ushort)puVar2[1] <= (short)param_3) {
        return;
      }
      *puVar2 = param_2;
      *(ushort *)(puVar2 + 1) = param_3;
      if ((short)*(ushort *)((long)puVar2 + 10) <= (short)param_4) {
        return;
      }
      goto LAB_0040aaac;
    }
  }
  *param_1 = uVar1 + 1;
  param_1[(ulong)uVar1 * 8 + 9] = param_4;
  puVar2 = (ulong *)(param_1 + (ulong)uVar1 * 8 + 4);
LAB_0040aa9f:
  *puVar2 = param_2;
  *(ushort *)(puVar2 + 1) = param_3;
  if ((short)*(ushort *)((long)puVar2 + 10) <= (short)param_4) {
    return;
  }
LAB_0040aaac:
  *(ushort *)((long)puVar2 + 10) = param_4;
  return;
}

