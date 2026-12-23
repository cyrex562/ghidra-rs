
undefined8 * FUN_14000e940(undefined8 *param_1,uint param_2)

{
  longlong *plVar1;
  uint uVar2;
  undefined8 *puVar3;
  
  puVar3 = &DAT_1400fff00;
  if (param_1 != (undefined8 *)0x0) {
    if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
      plVar1 = (longlong *)*param_1;
      *(undefined4 *)(plVar1 + 10) = 0x19;
      FUN_140020a40(plVar1,0x19);
    }
    else {
      puVar3 = (undefined8 *)(param_1[0x15] + (ulonglong)param_2 * 0x38);
    }
  }
  if ((*(ushort *)(puVar3 + 1) & 0x800) != 0) {
    *(ushort *)(puVar3 + 1) = *(ushort *)(puVar3 + 1) & 0xe7ff | 0x1000;
  }
  if (param_1 != (undefined8 *)0x0) {
    if ((*(uint *)(param_1 + 7) != 0) || (uVar2 = 0, *(char *)((longlong)*param_1 + 99) != '\0')) {
      uVar2 = FUN_1400303b0((longlong *)*param_1,*(uint *)(param_1 + 7));
    }
    *(uint *)(param_1 + 7) = uVar2;
  }
  return puVar3;
}

