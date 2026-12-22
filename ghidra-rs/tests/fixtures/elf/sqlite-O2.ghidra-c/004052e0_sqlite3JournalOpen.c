
undefined8
sqlite3JournalOpen(long param_1,undefined8 param_2,undefined1 (*param_3) [16],undefined4 param_4,
                  int param_5)

{
  int iVar1;
  undefined8 uVar2;
  
  *param_3 = (undefined1  [16])0x0;
  param_3[1] = (undefined1  [16])0x0;
  param_3[2] = (undefined1  [16])0x0;
  param_3[3] = (undefined1  [16])0x0;
  param_3[4] = (undefined1  [16])0x0;
  if (param_5 == 0) {
                    /* WARNING: Could not recover jumptable at 0x0040532f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (**(code **)(param_1 + 0x28))();
    return uVar2;
  }
  *(int *)(*param_3 + 0xc) = param_5;
  iVar1 = 0x3f8;
  if (0 < param_5) {
    iVar1 = param_5;
  }
  *(undefined4 *)(param_3[3] + 8) = param_4;
  *(undefined8 *)(param_3[4] + 8) = param_2;
  *(int *)(*param_3 + 8) = iVar1;
  *(undefined1 **)*param_3 = MemJournalMethods;
  *(long *)param_3[4] = param_1;
  return 0;
}

