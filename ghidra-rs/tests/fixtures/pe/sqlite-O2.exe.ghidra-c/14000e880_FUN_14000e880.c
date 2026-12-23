
ulonglong FUN_14000e880(undefined8 *param_1,uint param_2)

{
  longlong *plVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong *puVar4;
  
  puVar4 = &DAT_1400fff00;
  if (param_1 != (undefined8 *)0x0) {
    if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
      plVar1 = (longlong *)*param_1;
      *(undefined4 *)(plVar1 + 10) = 0x19;
      FUN_140020a40(plVar1,0x19);
    }
    else {
      puVar4 = (ulonglong *)(param_1[0x15] + (ulonglong)param_2 * 0x38);
    }
  }
  if (((~(uint)puVar4[1] & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
    uVar3 = puVar4[2];
  }
  else if (((uint)puVar4[1] & 1) == 0) {
    uVar3 = FUN_140033110(puVar4,1);
  }
  else {
    uVar3 = 0;
  }
  if (param_1 != (undefined8 *)0x0) {
    if ((*(uint *)(param_1 + 7) != 0) || (uVar2 = 0, *(char *)((longlong)*param_1 + 99) != '\0')) {
      uVar2 = FUN_1400303b0((longlong *)*param_1,*(uint *)(param_1 + 7));
    }
    *(uint *)(param_1 + 7) = uVar2;
  }
  return uVar3;
}

