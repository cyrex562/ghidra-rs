
void groupConcatValue(undefined8 *param_1)

{
  long lVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    lVar1 = createAggContext(param_1,0);
  }
  else {
    lVar1 = *(long *)(param_1[2] + 0x10);
  }
  if (lVar1 == 0) {
    return;
  }
  if (*(char *)(lVar1 + 0x1c) == '\x12') {
    *(undefined4 *)((long)param_1 + 0x24) = 0x12;
    sqlite3VdbeMemSetStr(*param_1,"string or blob too big",0xffffffffffffffff,1,0);
    return;
  }
  if (*(char *)(lVar1 + 0x1c) == '\a') {
    sqlite3_result_error_nomem();
    return;
  }
  if (*(uint *)(lVar1 + 0x18) == 0) {
    uVar3 = 0;
    uVar2 = 0;
  }
  else {
    *(undefined1 *)(*(long *)(lVar1 + 8) + (ulong)*(uint *)(lVar1 + 0x18)) = 0;
    uVar3 = *(undefined8 *)(lVar1 + 8);
    uVar2 = *(undefined4 *)(lVar1 + 0x18);
  }
  setResultStrOrError(param_1,uVar3,uVar2,1,0xffffffffffffffff);
  return;
}

