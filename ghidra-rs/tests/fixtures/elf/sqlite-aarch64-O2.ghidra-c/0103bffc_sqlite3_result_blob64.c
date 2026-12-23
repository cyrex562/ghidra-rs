
void sqlite3_result_blob64(long *param_1,undefined8 param_2,ulong param_3,code *param_4)

{
  bool bVar1;
  long lVar2;
  
  if (param_3 >> 0x1f == 0) {
    setResultStrOrError();
    return;
  }
  if (param_4 + -1 < (code *)0xfffffffffffffffd || param_4 == (code *)0xfffffffffffffffe) {
    (*param_4)(param_2);
  }
  lVar2 = *param_1;
  *(undefined4 *)((long)param_1 + 0x24) = 0x12;
  if (*(long *)(lVar2 + 0x28) == 0) {
    bVar1 = false;
  }
  else {
    bVar1 = *(int *)(*(long *)(lVar2 + 0x28) + 0x88) < 0x16;
  }
  if (((*(ushort *)(lVar2 + 8) & 0x2400) != 0) || (*(int *)(lVar2 + 0x20) != 0)) {
    vdbeMemClear(lVar2);
  }
  *(undefined8 *)(lVar2 + 0x30) = 0;
  *(char **)(lVar2 + 0x10) = "string or blob too big";
  *(undefined4 *)(lVar2 + 0xc) = 0x16;
  *(undefined2 *)(lVar2 + 8) = 0xa02;
  *(undefined1 *)(lVar2 + 10) = 1;
  if (((bVar1) && (*(long *)(lVar2 + 0x28) != 0)) &&
     (lVar2 = *(long *)(*(long *)(lVar2 + 0x28) + 0x158), lVar2 != 0)) {
    *(undefined4 *)(lVar2 + 0x18) = 0x12;
    *(int *)(lVar2 + 0x30) = *(int *)(lVar2 + 0x30) + 1;
  }
  return;
}

