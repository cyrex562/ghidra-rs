
undefined8 sqlite3NotPureFunc(undefined8 *param_1)

{
  ushort uVar1;
  undefined8 uVar2;
  char *pcVar3;
  
  pcVar3 = (char *)(*(long *)(param_1[3] + 0x90) + (long)*(int *)(param_1 + 4) * 0x18);
  if (*pcVar3 != '@') {
    return 1;
  }
  uVar1 = *(ushort *)(pcVar3 + 2);
  pcVar3 = "a CHECK constraint";
  if (((uVar1 & 4) == 0) && (pcVar3 = "an index", (uVar1 & 8) != 0)) {
    pcVar3 = "a generated column";
  }
  uVar2 = sqlite3_mprintf("non-deterministic use of %s() in %s",*(undefined8 *)(param_1[1] + 0x38),
                          pcVar3);
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,uVar2,0xffffffffffffffff,1,0xffffffffffffffff);
  sqlite3_free(uVar2);
  return 0;
}

