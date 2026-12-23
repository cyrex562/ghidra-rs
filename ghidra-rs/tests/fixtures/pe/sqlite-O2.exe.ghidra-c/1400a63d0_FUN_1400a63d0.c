
undefined8 FUN_1400a63d0(longlong param_1,longlong param_2,int param_3)

{
  undefined8 *puVar1;
  int iVar2;
  undefined8 *puVar3;
  uint uVar4;
  
  if (param_3 <= (int)(uint)*(ushort *)(param_2 + 0x30)) {
    return 0;
  }
  uVar4 = param_3 + 7U & 0xfffffff8;
  puVar3 = FUN_14001cfd0(param_1,(ulonglong)uVar4 * 8);
  if (puVar3 == (undefined8 *)0x0) {
    return 7;
  }
  FUN_1400d2d90(puVar3,*(undefined8 **)(param_2 + 0x38),(ulonglong)*(ushort *)(param_2 + 0x30) << 3)
  ;
  puVar1 = *(undefined8 **)(param_2 + 0x38);
  if (puVar1 == (undefined8 *)(param_2 + 0x48U)) goto LAB_1400a64a8;
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar1);
      goto LAB_1400a64a8;
    }
    if (puVar1 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar1) {
        *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar1;
        goto LAB_1400a64a8;
      }
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar1) {
        *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar1;
        goto LAB_1400a64a8;
      }
    }
  }
  if (puVar1 != (undefined8 *)0x0) {
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(puVar1);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar1);
  }
LAB_1400a64a8:
  *(undefined8 **)(param_2 + 0x38) = puVar3;
  *(short *)(param_2 + 0x30) = (short)uVar4;
  return 0;
}

