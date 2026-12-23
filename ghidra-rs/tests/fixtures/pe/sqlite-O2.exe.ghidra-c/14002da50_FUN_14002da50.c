
void FUN_14002da50(longlong param_1)

{
  undefined8 *puVar1;
  longlong lVar2;
  code *UNRECOVERED_JUMPTABLE;
  
  if (param_1 == 0) {
    return;
  }
  puVar1 = *(undefined8 **)(param_1 + 0x70);
  if ((*(byte *)((longlong)puVar1 + 0x34) & 0x20) == 0) {
    FUN_1400208a0(puVar1);
    return;
  }
  lVar2 = puVar1[5];
  *(int *)(lVar2 + 0x98) = *(int *)(lVar2 + 0x98) + -1;
  puVar1[4] = *(undefined8 *)(lVar2 + 0xa8);
  *(undefined8 **)(lVar2 + 0xa8) = puVar1;
  UNRECOVERED_JUMPTABLE = *(code **)(**(longlong **)(lVar2 + 0x48) + 0x90);
                    /* WARNING: Could not recover jumptable at 0x00014002daad. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)
            (*(longlong **)(lVar2 + 0x48),
             (ulonglong)(*(int *)(puVar1 + 6) - 1) * *(longlong *)(lVar2 + 0xc0),puVar1[1],
             UNRECOVERED_JUMPTABLE);
  return;
}

