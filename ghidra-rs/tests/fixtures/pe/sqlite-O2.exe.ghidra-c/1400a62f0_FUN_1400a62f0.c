
void FUN_1400a62f0(longlong param_1,longlong param_2)

{
  undefined8 *puVar1;
  int iVar2;
  
  puVar1 = *(undefined8 **)(param_2 + 0x38);
  if (puVar1 == (undefined8 *)(param_2 + 0x48U)) goto LAB_1400a637d;
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar1);
      goto LAB_1400a637d;
    }
    if (puVar1 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar1) {
        *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar1;
        goto LAB_1400a637d;
      }
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar1) {
        *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar1;
        goto LAB_1400a637d;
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
LAB_1400a637d:
  FUN_1400a7260(param_1,param_2);
  *(undefined8 **)(param_2 + 0x38) = (undefined8 *)(param_2 + 0x48U);
  *(undefined2 *)(param_2 + 0x2c) = 0;
  *(undefined2 *)(param_2 + 0x30) = 3;
  *(undefined4 *)(param_2 + 0x28) = 0;
  return;
}

