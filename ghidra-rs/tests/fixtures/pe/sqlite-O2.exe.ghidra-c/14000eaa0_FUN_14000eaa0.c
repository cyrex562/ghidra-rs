
undefined1 FUN_14000eaa0(undefined8 *param_1,uint param_2)

{
  longlong *plVar1;
  undefined1 uVar2;
  uint uVar3;
  undefined8 *puVar4;
  
  if (param_1 == (undefined8 *)0x0) {
    uVar2 = 5;
  }
  else {
    if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
      plVar1 = (longlong *)*param_1;
      *(undefined4 *)(plVar1 + 10) = 0x19;
      FUN_140020a40(plVar1,0x19);
      puVar4 = &DAT_1400fff00;
    }
    else {
      puVar4 = (undefined8 *)(param_1[0x15] + (ulonglong)param_2 * 0x38);
    }
    uVar2 = (&DAT_1400fd450)[*(ushort *)(puVar4 + 1) & 0x3f];
    if ((*(uint *)(param_1 + 7) != 0) || (uVar3 = 0, *(char *)((longlong)*param_1 + 99) != '\0')) {
      uVar3 = FUN_1400303b0((longlong *)*param_1,*(uint *)(param_1 + 7));
    }
    *(uint *)(param_1 + 7) = uVar3;
  }
  return uVar2;
}

