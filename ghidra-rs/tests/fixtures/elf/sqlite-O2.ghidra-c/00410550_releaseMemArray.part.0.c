
void releaseMemArray_part_0(ulong param_1,int param_2)

{
  long lVar1;
  ulong uVar2;
  ulong uVar3;
  
  lVar1 = *(long *)(param_1 + 0x28);
  uVar3 = (long)param_2 * 0x38 + param_1;
  if (*(long *)(lVar1 + 0x2f8) == 0) {
    do {
      if ((*(byte *)(param_1 + 9) & 0x24) == 0) {
        if (*(int *)(param_1 + 0x20) != 0) {
          sqlite3DbFreeNN(lVar1,*(undefined8 *)(param_1 + 0x18));
          *(undefined4 *)(param_1 + 0x20) = 0;
        }
      }
      else {
        vdbeMemClear(param_1);
      }
      uVar2 = param_1 + 0x38;
      *(undefined2 *)(param_1 + 8) = 0x80;
      param_1 = uVar2;
    } while (uVar2 < uVar3);
  }
  else {
    do {
      if ((*(int *)(param_1 + 0x20) != 0) && (*(long *)(param_1 + 0x18) != 0)) {
        sqlite3DbFreeNN(lVar1);
      }
      param_1 = param_1 + 0x38;
    } while (param_1 < uVar3);
  }
  return;
}

