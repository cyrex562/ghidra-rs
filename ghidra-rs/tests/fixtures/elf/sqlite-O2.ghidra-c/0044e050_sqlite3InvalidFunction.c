
void sqlite3InvalidFunction(undefined8 *param_1)

{
  undefined8 uVar1;
  
  uVar1 = sqlite3_mprintf("unable to use function %s in the requested context",
                          *(undefined8 *)(param_1[1] + 8));
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,uVar1,0xffffffffffffffff,1,0xffffffffffffffff);
  sqlite3_free(uVar1);
  return;
}

