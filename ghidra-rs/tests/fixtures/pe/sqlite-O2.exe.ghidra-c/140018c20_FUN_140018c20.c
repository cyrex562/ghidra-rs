
void FUN_140018c20(undefined8 *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  int iVar1;
  undefined8 *puVar2;
  
  puVar2 = FUN_140005e30((undefined1 (*) [16])"unable to use function %s in the requested context",
                         *(double *)(param_1[1] + 8),param_3,param_4);
  *(undefined4 *)((longlong)param_1 + 0x24) = 1;
  FUN_14000d980((longlong *)*param_1,puVar2,-1,'\x01',(undefined *)0xffffffffffffffff);
  if (puVar2 == (undefined8 *)0x0) {
    return;
  }
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(puVar2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140018c9d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(puVar2);
  return;
}

